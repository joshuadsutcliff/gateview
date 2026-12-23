// Gateview Application Shell (Zero Inline Handlers, Native <dialog>, Full ARIA, Hash Routing, Hold-to-Confirm)

let BUNDLE = null;
let MATRIX_FILTER = 'all';
let COMPLIANCE_PROFILE = (function () {
  try {
    return localStorage.getItem('gateview.compliance.profile') || 'standard';
  } catch (e) {
    return 'standard';
  }
})();
let FLEET_TARGETS = [];
let FLEET_SORT = { col: 'client_name', dir: 1 };
let RULE_SORT = { col: 'order', dir: 1 };
let SNAP_SORT = { col: 'id', dir: -1 };
let TRACE_SORT = { col: 'order', dir: 1 };
let SNAP_LIST = [];
let LAST_SIM = null;
let PENDING_ACCEPT = null;
let PENDING_XML_DOWNLOAD = null;
let WHATIF_ACTIVE = false;
let WHATIF_RULES = null;
let WHATIF_DELTA = null;
let PRUNE_ONLY = false;
let SIM_INITIALIZED = false;
let GEO_LOADED_ONCE = false;
let LAST_FOCUS_BY_DIALOG = new WeakMap();
let OPEN_MENU_TRIGGER = null;
let OPEN_POPOVER_TRIGGER = null;

const TAB_KEYS = ['topo', 'matrix', 'sim', 'rules', 'msp', 'geo'];
window.ACTIVE_TAB = 'topo';

function csrfHeaders(extra = {}) {
  const token = document.querySelector('meta[name="gateview-csrf"]')?.getAttribute('content') || '';
  return Object.assign({ 'X-Gateview-Token': token }, extra);
}

async function apiFetch(url, options = {}, timeoutMs = 15000) {
  const opts = Object.assign({}, options);
  if (!opts.signal) {
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      opts.signal = AbortSignal.timeout(timeoutMs);
    } else {
      const ctrl = new AbortController();
      setTimeout(() => ctrl.abort(), timeoutMs);
      opts.signal = ctrl.signal;
    }
  }
  return fetch(url, opts);
}
window.apiFetch = apiFetch;

function debounce(fn, waitMs = 200) {
  let timer = null;
  return function (...args) {
    clearTimeout(timer);
    timer = setTimeout(() => fn.apply(this, args), waitMs);
  };
}

function announceStatus(msg) {
  const el = document.getElementById('srAnnounce');
  if (!el) return;
  el.textContent = '';
  requestAnimationFrame(() => {
    el.textContent = msg;
  });
}
window.announceStatus = announceStatus;

function showToast(msg, kind = 'info', durationMs = 4000) {
  const region = document.getElementById('toastRegion');
  if (!region) return;
  const t = document.createElement('div');
  t.className = `toast ${kind === 'error' ? 'toast-error' : kind === 'ok' ? 'toast-ok' : kind === 'warn' ? 'toast-warn' : ''}`;
  const span = document.createElement('span');
  span.textContent = msg;
  const close = document.createElement('button');
  close.type = 'button';
  close.className = 'btn btn-icon-sm btn-ghost';
  close.setAttribute('aria-label', 'Dismiss notification');
  close.textContent = '×';
  close.addEventListener('click', () => t.remove());
  t.appendChild(span);
  t.appendChild(close);
  region.appendChild(t);
  announceStatus(msg);
  if (durationMs > 0) setTimeout(() => t.remove(), durationMs);
}
window.showToast = showToast;

function setAppError(msg) {
  const bar = document.getElementById('appErrorBanner');
  const txt = document.getElementById('appErrorText');
  if (!bar || !txt) return;
  if (!msg) {
    bar.classList.add('hidden');
    txt.textContent = '';
  } else {
    txt.textContent = msg;
    bar.classList.remove('hidden');
  }
}

// ---- Rolling Odometer Counter ----
function setOdometerText(el, text) {
  if (!el) return;
  const reduced = window.reducedMotionMql ? window.reducedMotionMql.matches : false;
  const prev = el.dataset.odoVal || '';
  el.dataset.odoVal = text;
  if (reduced || prev === text || !/[\d]/.test(text)) {
    el.textContent = text;
    return;
  }
  el.innerHTML = '';
  el.classList.add('odo');
  const srText = document.createElement('span');
  srText.className = 'sr-only';
  srText.textContent = text;
  const visual = document.createElement('span');
  visual.setAttribute('aria-hidden', 'true');
  visual.style.display = 'inline-flex';
  visual.style.alignItems = 'center';
  const chars = [...text];
  chars.forEach((ch, idx) => {
    if (ch >= '0' && ch <= '9') {
      const target = Number(ch);
      const prevChar = prev[idx];
      const start = prevChar >= '0' && prevChar <= '9' ? Number(prevChar) : 0;
      const box = document.createElement('span');
      box.className = 'odo-digit';
      const reel = document.createElement('span');
      reel.className = 'odo-reel';
      for (let d = 0; d <= 9; d++) {
        const sp = document.createElement('span');
        sp.textContent = String(d);
        reel.appendChild(sp);
      }
      reel.style.transform = `translateY(${-start * 1.15}em)`;
      box.appendChild(reel);
      visual.appendChild(box);
      requestAnimationFrame(() => {
        reel.style.transform = `translateY(${-target * 1.15}em)`;
      });
    } else {
      const sep = document.createElement('span');
      sep.textContent = ch;
      visual.appendChild(sep);
    }
  });
  el.appendChild(srText);
  el.appendChild(visual);
}

// ---- Theme Toggle & Reactivity ----
function syncThemeButton() {
  const btn = document.getElementById('btnThemeToggle');
  const lbl = document.getElementById('themeBtnLabel');
  const icon = document.getElementById('themeIcon');
  if (!btn) return;
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  if (lbl) lbl.textContent = isLight ? 'Dark' : 'Light';
  if (icon) {
    icon.innerHTML = isLight
      ? '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>'
      : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>';
  }
  btn.setAttribute('aria-label', isLight ? 'Switch to dark theme' : 'Switch to light theme');
}

function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try {
    localStorage.setItem('gateview-theme', next);
  } catch (e) {
    void e;
  }
  syncThemeButton();
  if (BUNDLE && typeof renderTopology === 'function') renderTopology(BUNDLE.graph);
  if (typeof renderGeoMap === 'function') renderGeoMap();
  if (LAST_SIM) renderSimResult(LAST_SIM.data, LAST_SIM.payload);
  if (document.getElementById('aliasNatDialog')?.open) renderAliasNatContent();
}

// ---- Rail Collapse / Expand + Active Indicator Slide ----
function isRailExpanded() {
  const shell = document.getElementById('appShell');
  return !!shell && shell.classList.contains('rail-expanded');
}

function setRailExpanded(expanded, persist = true) {
  const shell = document.getElementById('appShell');
  const btn = document.getElementById('btnToggleRail');
  if (!shell) return;
  document.documentElement.classList.toggle('rail-pref-expanded', expanded);
  shell.classList.toggle('rail-expanded', expanded);
  shell.classList.toggle('rail-force-collapsed', !expanded);
  if (btn) {
    btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
    btn.setAttribute('aria-label', expanded ? 'Collapse navigation rail' : 'Expand navigation rail');
    const lbl = btn.querySelector('.rail-label');
    if (lbl) lbl.textContent = expanded ? 'Collapse' : 'Expand';
  }
  if (persist) {
    try {
      localStorage.setItem('gateview.rail.expanded', expanded ? '1' : '0');
    } catch (e) {
      void e;
    }
  }
  requestAnimationFrame(positionRailIndicator);
}

function closeMobileRail(restoreFocus = false) {
  const shell = document.getElementById('appShell');
  const rail = document.getElementById('navRail');
  const wasOpen = !!shell?.classList.contains('mobile-rail-open');
  const hadFocus = !!rail && rail.contains(document.activeElement);
  shell?.classList.remove('mobile-rail-open');
  document.getElementById('railBackdrop')?.classList.add('hidden');
  const menuBtn = document.getElementById('btnMobileMenu');
  menuBtn?.setAttribute('aria-expanded', 'false');
  if (wasOpen && hadFocus && window.innerWidth <= 900) {
    if (restoreFocus) menuBtn?.focus();
    else document.getElementById('mainWorkspace')?.focus({ preventScroll: true });
  }
}

function positionRailIndicator() {
  const ind = document.getElementById('railIndicator');
  const active = document.querySelector('#primaryTablist .rail-tab.active');
  if (!ind || !active) return;
  ind.style.height = `${Math.max(24, active.offsetHeight - 8)}px`;
  ind.style.transform = `translateY(${active.offsetTop + 4}px)`;
}

// ---- Hash-Persisted Tab Switching ----
function switchTabByName(name, updateHash = true) {
  const valid = TAB_KEYS.includes(name) ? name : 'topo';
  window.ACTIVE_TAB = valid;

  document.querySelectorAll('section[id^="tab-"]').forEach((el) => {
    el.classList.toggle('hidden', el.id !== `tab-${valid}`);
  });
  document.querySelectorAll('#primaryTablist .rail-tab').forEach((t) => {
    const active = t.dataset.tab === valid;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.tabIndex = active ? 0 : -1;
  });
  document.querySelectorAll('#mobileBottomNav .mob-tab').forEach((t) => {
    const active = t.dataset.tab === valid;
    t.classList.toggle('active', active);
    if (active) t.setAttribute('aria-current', 'page');
    else t.removeAttribute('aria-current');
  });

  if (updateHash && location.hash !== `#${valid}`) {
    history.replaceState(null, '', `#${valid}`);
  }
  closeMobileRail();
  closeMenus();
  requestAnimationFrame(positionRailIndicator);

  if (valid === 'sim' && BUNDLE && !SIM_INITIALIZED) {
    ensureInitialSim();
  }
  if (valid === 'geo') {
    if (!GEO_LOADED_ONCE && typeof loadGeoTraffic === 'function') {
      GEO_LOADED_ONCE = true;
      loadGeoTraffic();
    } else if (typeof renderGeoMap === 'function') {
      renderGeoMap();
    }
  }
  if (typeof window.syncGeoTimers === 'function') window.syncGeoTimers();
}
window.switchTabByName = switchTabByName;
window.markSimInitialized = function () { SIM_INITIALIZED = true; };

// ---- Native <dialog> Management with Focus Restoration ----
function openModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg) return;
  const active = document.activeElement;
  if (active && active !== document.body && active.isConnected) {
    LAST_FOCUS_BY_DIALOG.set(dlg, active);
  }
  if (id === 'connectDialog') clearConnectCredentials();
  if (!dlg.open) dlg.showModal();
}
window.openModal = openModal;

function closeModal(id) {
  const dlg = document.getElementById(id);
  if (!dlg || !dlg.open) return;
  if (id === 'connectDialog') clearConnectCredentials();
  dlg.close();
}
window.closeModal = closeModal;

function clearConnectCredentials() {
  const keyEl = document.getElementById('apiKey');
  const secEl = document.getElementById('apiSecret');
  const errEl = document.getElementById('apiErr');
  const upErr = document.getElementById('uploadErr');
  if (keyEl) keyEl.value = '';
  if (secEl) secEl.value = '';
  if (errEl) errEl.textContent = '';
  if (upErr) upErr.textContent = '';
}

function setConnectTab(tab) {
  const isApi = tab !== 'xml';
  document.getElementById('connectApiForm')?.classList.toggle('hidden', !isApi);
  document.getElementById('connectPanelXml')?.classList.toggle('hidden', isApi);
  document.querySelectorAll('#connectTablist [role="tab"]').forEach((t) => {
    const active = t.dataset.connectTab === (isApi ? 'api' : 'xml');
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.tabIndex = active ? 0 : -1;
  });
}

function focusAcceptRiskFallback() {
  const topStrip = document.getElementById('rulesTopStrip');
  const auditBox = document.getElementById('auditBox');
  const fallback =
    topStrip && !topStrip.classList.contains('hidden') && auditBox
      ? auditBox
      : topStrip && !topStrip.classList.contains('hidden')
        ? topStrip
        : document.getElementById('mainWorkspace');
  if (fallback) {
    if (!fallback.hasAttribute('tabindex')) fallback.tabIndex = -1;
    fallback.focus({ preventScroll: true });
  }
}

function bindDialogs() {
  document.querySelectorAll('dialog.app-dialog').forEach((dlg) => {
    dlg.addEventListener('click', (ev) => {
      if (ev.target === dlg) dlg.close();
    });
    dlg.addEventListener('close', () => {
      if (dlg.id === 'connectDialog') clearConnectCredentials();
      if (typeof window.disarmHoldButtons === 'function') window.disarmHoldButtons(dlg);
      const prev = LAST_FOCUS_BY_DIALOG.get(dlg);
      if (prev && prev !== document.body && prev.isConnected && typeof prev.focus === 'function') {
        prev.focus();
      } else if (dlg.id === 'acceptRiskDialog') {
        focusAcceptRiskFallback();
      }
      LAST_FOCUS_BY_DIALOG.delete(dlg);
    });
  });
}

// ---- Dynamic Menus & Popovers ----
function closePopover(restoreFocus = false) {
  document.getElementById('globalPopover')?.classList.add('hidden');
  const trigger = OPEN_POPOVER_TRIGGER;
  OPEN_POPOVER_TRIGGER = null;
  if (restoreFocus && trigger && trigger.isConnected && typeof trigger.focus === 'function') {
    trigger.focus();
  }
}
window.closePopover = closePopover;

function closeMenus(restoreFocus = false) {
  const exp = document.getElementById('exportMenu');
  if (exp) exp.classList.add('hidden');
  document.getElementById('btnExportMenu')?.setAttribute('aria-expanded', 'false');
  const rowM = document.getElementById('rowActionMenu');
  if (rowM) {
    rowM.classList.add('hidden');
    rowM.innerHTML = '';
  }
  const trigger = OPEN_MENU_TRIGGER;
  if (trigger) {
    trigger.setAttribute('aria-expanded', 'false');
    OPEN_MENU_TRIGGER = null;
    if (restoreFocus && trigger.isConnected && typeof trigger.focus === 'function') {
      trigger.focus();
    }
  }
}

function positionFloatingEl(el, x, y, preferredAlignRight = false) {
  el.classList.remove('hidden');
  const rect = el.getBoundingClientRect();
  const margin = 10;
  let left = preferredAlignRight ? x - rect.width : x;
  let top = y;
  if (left + rect.width > window.innerWidth - margin) {
    left = window.innerWidth - rect.width - margin;
  }
  if (top + rect.height > window.innerHeight - margin) {
    top = Math.max(margin, y - rect.height - 8);
  }
  left = Math.max(margin, left);
  top = Math.max(margin, top);
  el.style.left = `${Math.round(left)}px`;
  el.style.top = `${Math.round(top)}px`;
}

function showPopoverAt(html, x, y, triggerEl = null) {
  const p = document.getElementById('globalPopover');
  if (!p) return;
  closeMenus();
  const candidate = triggerEl || document.activeElement;
  OPEN_POPOVER_TRIGGER = candidate && candidate !== document.body && candidate.isConnected ? candidate : null;
  p.innerHTML = html;
  positionFloatingEl(p, x + 10, y + 10, false);
}
window.showPopoverAt = showPopoverAt;

// ---- Hold-to-Confirm (700ms draining back) + Keyboard Two-Step ----
function triggerHoldAction(btn) {
  const act = btn.getAttribute('data-hold-action');
  const id = btn.getAttribute('data-hold-id');
  if (act === 'delete-snap' && id) deleteSnap(Number(id), btn);
  else if (act === 'delete-target' && id) deleteTargetNow(Number(id), btn);
  else if (act === 'revoke-acceptance' && id) revokeAcceptance(Number(id), btn);
  else if (act === 'geo-push-exec') executeGeoIpPush();
}

function initHoldConfirmDelegation() {
  let holdTimer = null;
  let activeBtn = null;
  let armedBtn = null;
  let armedResetTimer = null;
  let holdStartedAt = 0;

  const onActivePointerLeave = () => {
    cancelHold();
  };

  const cancelHold = () => {
    if (holdTimer) {
      clearTimeout(holdTimer);
      holdTimer = null;
    }
    if (activeBtn) {
      activeBtn.removeEventListener('pointerleave', onActivePointerLeave);
      activeBtn.classList.remove('is-holding');
      activeBtn = null;
    }
    holdStartedAt = 0;
  };

  const disarm = () => {
    if (armedResetTimer) clearTimeout(armedResetTimer);
    armedResetTimer = null;
    if (armedBtn) {
      armedBtn.classList.remove('is-armed');
      const lbl = armedBtn.querySelector('[data-orig-label]') || (armedBtn.hasAttribute('data-orig-label') ? armedBtn : null);
      if (lbl) {
        lbl.textContent = lbl.dataset.origLabel;
        delete lbl.dataset.origLabel;
      }
      armedBtn = null;
    }
  };
  window.disarmHoldButtons = (scope) => {
    if (!armedBtn) return;
    if (!scope || scope === armedBtn || (scope.contains && scope.contains(armedBtn))) disarm();
  };

  document.addEventListener('pointerdown', (ev) => {
    const btn = ev.target.closest('[data-hold-action]');
    if (!btn || btn.disabled || ev.button !== 0) return;
    cancelHold();
    activeBtn = btn;
    holdStartedAt = Date.now();
    btn.classList.add('is-holding');
    btn.dataset.holdCompleted = '0';
    btn.addEventListener('pointerleave', onActivePointerLeave);
    holdTimer = setTimeout(() => {
      holdTimer = null;
      btn.removeEventListener('pointerleave', onActivePointerLeave);
      btn.classList.remove('is-holding');
      btn.dataset.holdCompleted = '1';
      activeBtn = null;
      holdStartedAt = 0;
      disarm();
      triggerHoldAction(btn);
      setTimeout(() => {
        if (btn.dataset.holdCompleted === '1') btn.dataset.holdCompleted = '0';
      }, 250);
    }, 700);
  });

  ['pointerup', 'pointercancel'].forEach((evt) => {
    document.addEventListener(evt, () => {
      const elapsed = holdStartedAt ? Date.now() - holdStartedAt : 0;
      const wasActive = !!activeBtn;
      cancelHold();
      if (wasActive && elapsed > 0 && elapsed < 650) {
        announceStatus('Hold button for 0.7 seconds to confirm, or press Enter twice.');
      }
    });
  });

  // Accessible keyboard two-step confirmation fallback when clicked without pointer hold
  document.addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-hold-action]');
    if (!btn || btn.disabled) return;
    if (btn.dataset.holdCompleted === '1') {
      btn.dataset.holdCompleted = '0';
      ev.preventDefault();
      return;
    }
    if (ev.detail === 0) {
      if (armedBtn === btn) {
        disarm();
        triggerHoldAction(btn);
      } else {
        disarm();
        armedBtn = btn;
        btn.classList.add('is-armed');
        const span = btn.querySelector('span') || btn;
        if (!('origLabel' in span.dataset)) span.dataset.origLabel = span.textContent;
        span.textContent = 'Confirm?';
        announceStatus('Press Enter or Space again to confirm.');
        armedResetTimer = setTimeout(disarm, 3500);
      }
    }
  });
}

// ---- Arrow Key Navigation for Tablists ----
function bindTablistKeyboard(containerSelector, onSelect) {
  const el = document.querySelector(containerSelector);
  if (!el) return;
  el.addEventListener('keydown', (ev) => {
    const tabs = [...el.querySelectorAll('[role="tab"]')];
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    let next = -1;
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') next = (idx + 1) % tabs.length;
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') next = (idx - 1 + tabs.length) % tabs.length;
    else if (ev.key === 'Home') next = 0;
    else if (ev.key === 'End') next = tabs.length - 1;
    if (next < 0) return;
    ev.preventDefault();
    tabs[next].focus();
    onSelect(tabs[next]);
  });
}

// ---- Zone Helpers ----
function zoneObj(id) {
  if (!BUNDLE) return null;
  return BUNDLE.snapshot.interfaces.find((i) => i.id.toLowerCase() === String(id).toLowerCase());
}
window.zoneObj = zoneObj;

function zoneFriendly(id, withCidr = false) {
  if (id === 'any') return 'Internet / Any';
  if (id === 'floating') return 'Floating';
  const z = zoneObj(id);
  if (!z) return String(id).toUpperCase();
  if (withCidr && z.cidr) return `${z.name} (${z.id} · ${z.cidr})`;
  return `${z.name} (${z.id})`;
}

function zoneShort(id) {
  if (id === 'any') return 'Internet / Any';
  const z = zoneObj(id);
  return z ? z.name : String(id).toUpperCase();
}

function sampleIpForZone(id) {
  if (id === 'any') return '1.1.1.1';
  const z = zoneObj(id);
  if (z && z.cidr) {
    const base = z.cidr.split('/')[0].split('.');
    if (base.length === 4) {
      base[3] = '50';
      return base.join('.');
    }
  }
  return id === 'wan' ? '10.0.0.25' : '192.168.1.50';
}

function findBackingRules(srcZone, dstZone, actionFilter = null) {
  if (!BUNDLE) return [];
  const cell = (BUNDLE.matrix?.cells || []).find(
    (c) =>
      c.src_zone.toLowerCase() === srcZone.toLowerCase() &&
      c.dst_zone.toLowerCase() === dstZone.toLowerCase(),
  );
  if (cell && Array.isArray(cell.backing_rule_ids)) {
    const byId = new Map(BUNDLE.snapshot.rules.map((r) => [r.id, r]));
    return cell.backing_rule_ids
      .map((id) => byId.get(id))
      .filter((r) => r && (!actionFilter || r.action === actionFilter));
  }
  return BUNDLE.snapshot.rules.filter((r) => {
    if (!r.enabled || r.automatic) return false;
    if (actionFilter && r.action !== actionFilter) return false;
    const onSrc =
      r.interface === 'floating' ||
      r.interface.toLowerCase().split(',').map((x) => x.trim()).includes(srcZone.toLowerCase());
    if (!onSrc) return false;
    const dl = r.dst.toLowerCase();
    if (dstZone === 'any') return dl === 'any' || dl === '*';
    return dl === 'any' || dl === 'rfc1918' || dl === dstZone.toLowerCase() || dl === dstZone.toLowerCase() + 'ip';
  });
}
window.findBackingRules = findBackingRules;

function expandAliasValues(name, visited = new Set()) {
  if (!BUNDLE) return [];
  const key = Object.keys(BUNDLE.snapshot.aliases).find((k) => k.toLowerCase() === name.toLowerCase());
  if (!key || visited.has(key.toLowerCase())) return [];
  visited.add(key.toLowerCase());
  const a = BUNDLE.snapshot.aliases[key];
  const out = [];
  for (const v of a.values) {
    const nested = expandAliasValues(v, visited);
    if (nested.length) out.push(...nested);
    else out.push(v);
  }
  return out;
}

function renderEndpointCell(val, negated = false) {
  const pre = negated ? '!' : '';
  if (BUNDLE && Object.keys(BUNDLE.snapshot.aliases).some((k) => k.toLowerCase() === val.toLowerCase())) {
    return `${pre}<button type="button" class="alias-pill" data-alias-name="${escHtml(val)}">${escHtml(val)}</button>`;
  }
  const z = zoneObj(val);
  if (z) return `${pre}<span title="${escHtml(z.cidr || z.device)}">${escHtml(z.name)}</span>`;
  return `${pre}${escHtml(val)}`;
}

function openAliasPopover(name, ev) {
  if (ev) ev.stopPropagation();
  if (!BUNDLE) return;
  const key = Object.keys(BUNDLE.snapshot.aliases).find((k) => k.toLowerCase() === name.toLowerCase());
  if (!key) return;
  const a = BUNDLE.snapshot.aliases[key];
  const resolved = expandAliasValues(key);
  const html = `
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; gap:8px;">
      <strong style="font-weight:600;">${escHtml(a.name)} <span class="chip">${escHtml(a.alias_type)}</span></strong>
      <button type="button" class="btn btn-icon-sm" data-close-popover="1" aria-label="Close alias details">×</button>
    </div>
    <div class="text-muted" style="font-size:11.5px; margin-bottom:8px;">${escHtml(a.description || 'Firewall alias')}</div>
    <div class="insp-sec">Direct Values</div>
    <div style="margin-bottom:8px;">${a.values.map((v) => `<span class="chip">${escHtml(v)}</span>`).join('')}</div>
    ${resolved.join(',') !== a.values.join(',') ? `<div class="insp-sec">Expanded (Nested Resolved)</div><div>${resolved.map((v) => `<span class="chip text-accent">${escHtml(v)}</span>`).join('')}</div>` : ''}
  `;
  const x = ev?.clientX || ev?.target?.getBoundingClientRect?.().left || 320;
  const y = ev?.clientY || ev?.target?.getBoundingClientRect?.().bottom || 180;
  const trigger = ev?.target?.closest?.('[data-alias-name]') || null;
  showPopoverAt(html, x, y, trigger);
}

// ---- Resizable Split Panes ----
function startSplitDrag(ev, sideId) {
  ev.preventDefault();
  const side = document.getElementById(sideId);
  if (!side || side.classList.contains('collapsed')) return;
  const startX = ev.clientX;
  const startW = side.getBoundingClientRect().width;
  ev.target.classList.add('dragging');
  const onMove = (m) => {
    const nw = Math.max(240, Math.min(window.innerWidth * 0.52, startW + (startX - m.clientX)));
    side.style.width = `${nw}px`;
  };
  const onUp = () => {
    ev.target.classList.remove('dragging');
    window.removeEventListener('mousemove', onMove);
    window.removeEventListener('mouseup', onUp);
  };
  window.addEventListener('mousemove', onMove);
  window.addEventListener('mouseup', onUp);
}

function toggleSide(id) {
  document.getElementById(id)?.classList.toggle('collapsed');
}

// ---- Data Loading ----
function setComplianceProfile(prof) {
  COMPLIANCE_PROFILE = prof;
  try {
    localStorage.setItem('gateview.compliance.profile', prof);
  } catch (e) {
    void e;
  }
  loadCurrent();
}

async function loadCurrent() {
  const sel = document.getElementById('complianceProfileSelect');
  if (sel) sel.value = COMPLIANCE_PROFILE;
  const pdfBtn = document.getElementById('btnExportPdf');
  if (pdfBtn) pdfBtn.href = `/api/export/report?profile=${encodeURIComponent(COMPLIANCE_PROFILE)}`;
  const mdBtn = document.getElementById('btnExportMd');
  if (mdBtn) mdBtn.href = `/api/export/markdown?profile=${encodeURIComponent(COMPLIANCE_PROFILE)}`;

  try {
    const res = await apiFetch(`/api/snapshot?profile=${encodeURIComponent(COMPLIANCE_PROFILE)}`, {}, 15000);
    if (!res.ok) {
      setAppError(`Failed to load active snapshot (HTTP ${res.status}): ${await res.text()}`);
      return;
    }
    setAppError(null);
    BUNDLE = await res.json();
    renderAll();
    loadSnapshots();
    loadFleetTargets();
  } catch (err) {
    setAppError(`Unable to load snapshot: ${err?.message || 'network timeout'}`);
  }
}

function renderAll() {
  window.BUNDLE = BUNDLE;
  syncThemeButton();
  if (typeof renderGeoSourceState === 'function') renderGeoSourceState();
  const { snapshot: s, audit: a, matrix: m, graph: g } = BUNDLE;
  document.getElementById('hdrMeta').textContent = `${s.hostname} · ${s.platform.toUpperCase()} · ${s.source}`;
  document.getElementById('sampleDataTag')?.classList.toggle('hidden', !(s.source || '').startsWith('fixture:'));
  const hdrSel = document.getElementById('hdrSnapSelect');
  if (hdrSel && BUNDLE.snapshot_id) hdrSel.value = String(BUNDLE.snapshot_id);

  const scoreEl = document.getElementById('kScore');
  setOdometerText(scoreEl, `${a.score}`);
  scoreEl.style.color = a.score >= 85 ? 'var(--allow)' : a.score >= 60 ? 'var(--warn)' : 'var(--block)';
  const fcEl = document.getElementById('kFindingsCount');
  if (fcEl) fcEl.textContent = `(${a.findings.length})`;

  setOdometerText(document.getElementById('kRules'), `${a.enabled_rules}/${a.total_rules}`);
  setOdometerText(document.getElementById('kIfaces'), `${s.interfaces.length}`);
  setOdometerText(document.getElementById('kAliases'), `${Object.keys(s.aliases).length}/${s.nat_rules.length}`);
  const statesPill = document.getElementById('kStatesPill');
  if (statesPill) {
    if (s.active_states != null) {
      setOdometerText(document.getElementById('kStates'), s.active_states.toLocaleString());
      statesPill.classList.remove('hidden');
    } else {
      statesPill.classList.add('hidden');
    }
  }

  const ifaces = s.interfaces.length ? s.interfaces : [{ id: 'wan', name: 'WAN' }, { id: 'lan', name: 'LAN' }];
  document.getElementById('simIface').innerHTML = ifaces
    .map((i) => `<option value="${escHtml(i.id)}">${escHtml(zoneFriendly(i.id, true))}</option>`)
    .join('');
  document.getElementById('ruleIfaceFilter').innerHTML =
    '<option value="">All interfaces</option>' +
    ifaces.map((i) => `<option value="${escHtml(i.id)}">${escHtml(zoneFriendly(i.id))}</option>`).join('');

  renderTopology(g);
  renderMatrix(m);
  renderSimPresets();
  if (window.ACTIVE_TAB === 'sim' && !SIM_INITIALIZED) ensureInitialSim();
  renderRulesSummary(s);
  renderAudit(a);
  renderRules();
}

// ---- Matrix ----
function setMatrixFilter(f, btn) {
  MATRIX_FILTER = f;
  document.querySelectorAll('#matrixFilterGroup .pill').forEach((p) => {
    const active = p === btn;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  if (BUNDLE) renderMatrix(BUNDLE.matrix);
}

function renderMatrix(m) {
  const tbl = document.getElementById('matrixTable');
  if (!tbl || !m) return;
  const compact = !!document.getElementById('matrixCompact')?.checked;
  tbl.classList.toggle('compact', compact);

  const head =
    '<tr><th class="row-hdr">SRC \\ DST</th>' +
    m.zones
      .map((z) => {
        const o = zoneObj(z);
        return `<th><div>${escHtml(zoneShort(z))}</div><div class="text-muted" style="font-size:9.5px; font-weight:400;">${escHtml(o?.cidr || (z === 'any' ? '0.0.0.0/0' : z))}</div></th>`;
      })
      .join('') +
    '</tr>';

  const srcZones = m.zones.filter((z) => z !== 'any');
  const rows = srcZones
    .map((sz) => {
      const so = zoneObj(sz);
      let cols = `<th class="row-hdr"><div>${escHtml(zoneShort(sz))}</div><div class="text-muted" style="font-size:9.5px; font-weight:400;">${escHtml(so?.cidr || sz)}</div></th>`;
      for (const dz of m.zones) {
        if (sz === dz) {
          cols += '<td class="cell-diag">Intra-VLAN</td>';
          continue;
        }
        const c = m.cells.find((x) => x.src_zone === sz && x.dst_zone === dz);
        if (!c) {
          cols += '<td class="cell-implicitdeny">-</td>';
          continue;
        }
        const isAllow = c.status === 'allowall' || c.status === 'allowpartial';
        const dim = (MATRIX_FILTER === 'allow' && !isAllow) || (MATRIX_FILTER === 'block' && isAllow);
        const cls = `cell-${escHtml(c.status)}`;
        const label =
          c.status === 'allowall'
            ? 'ALLOW ALL'
            : c.status === 'allowpartial'
              ? 'PARTIAL'
              : c.status === 'blocked'
                ? 'BLOCKED'
                : 'DENY';
        const chips = compact ? '' : `<div>${c.ports.slice(0, 3).map((p) => `<span class="chip">${escHtml(p)}</span>`).join('')}</div>`;
        cols += `<td class="${cls}" style="${dim ? 'opacity:0.18;' : ''}">
          <button type="button" class="matrix-cell-btn" data-matrix-src="${escHtml(sz)}" data-matrix-dst="${escHtml(dz)}" data-dst-label="→ ${escHtml(zoneShort(dz))}">
            <span class="sr-only">${escHtml(zoneShort(sz))} to ${escHtml(zoneShort(dz))}: </span>
            <span style="font-weight:600; font-size:10.5px;">${label}</span>
            ${chips}
            <span aria-hidden="true" style="font-size:10px; opacity:0.86;">${c.pass_rules}P / ${c.block_rules}B</span>
            <span class="sr-only">, ${c.pass_rules} pass, ${c.block_rules} block</span>
          </button>
        </td>`;
      }
      return `<tr>${cols}</tr>`;
    })
    .join('');
  tbl.innerHTML = head + rows;
}

function inspectMatrixCell(srcZ, dstZ, btnEl) {
  document.querySelectorAll('table.matrix td.selected-cell').forEach((x) => x.classList.remove('selected-cell'));
  if (btnEl) btnEl.closest('td')?.classList.add('selected-cell');
  const side = document.getElementById('matrixInspector');
  if (!side) return;
  side.classList.remove('collapsed');
  const cell = BUNDLE.matrix.cells.find((c) => c.src_zone === srcZ && c.dst_zone === dstZ);
  const rules = findBackingRules(srcZ, dstZ);
  const firstPort = cell?.ports?.[0]?.split('/')?.pop();
  const portNum = firstPort && /^\d+$/.test(firstPort) ? parseInt(firstPort, 10) : 443;

  side.innerHTML = `
    <div class="sheet-handle">
      <h2 class="insp-title">${escHtml(zoneShort(srcZ))} → ${escHtml(zoneShort(dstZ))}</h2>
      <button type="button" class="btn btn-icon-sm" data-toggle-side="matrixInspector" aria-label="Close inspector">×</button>
    </div>
    <div class="insp-title insp-title-desktop"><h2>${escHtml(zoneShort(srcZ))} → ${escHtml(zoneShort(dstZ))}</h2></div>
    <div class="mono text-muted" style="font-size:11.5px;">${escHtml(zoneFriendly(srcZ))} → ${escHtml(zoneFriendly(dstZ))}</div>
    <div style="display:flex; gap:5px; flex-wrap:wrap;">${(cell?.ports || []).map((p) => `<span class="chip">${escHtml(p)}</span>`).join('') || '<span class="chip">Implicit Deny</span>'}</div>
    <button type="button" class="btn btn-primary" data-sim-src="${escHtml(srcZ)}" data-sim-dst="${escHtml(dstZ)}" data-sim-port="${portNum}">Test in Packet Simulator →</button>
    <div>
      <h3 class="insp-sec">Matching Rules (${rules.length})</h3>
      ${
        rules
          .map(
            (r) => `
        <button type="button" class="flow-row flow-row-btn" data-jump-rule="${escHtml(r.id)}">
          <div style="display:flex; justify-content:space-between; margin-bottom:3px; gap:6px;">
            <span class="mono" style="font-weight:600;">#${escHtml(r.order)} ${r.floating ? '(FLT)' : escHtml(zoneShort(r.interface))}</span>
            <span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span>
          </div>
          <div class="mono text-accent" style="font-size:11px;">${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</div>
          <div class="text-muted" style="font-size:11px; margin-top:2px;">${escHtml(r.description || '-')}</div>
        </button>`,
          )
          .join('') || '<div class="text-muted" style="font-size:12px;">No explicit rule matches (hits implicit default deny).</div>'
      }
    </div>
  `;
}

// ---- Packet Simulator (deferred until tab opens!) ----
function renderSimPresets() {
  const el = document.getElementById('simPresets');
  if (!el || !BUNDLE) return;
  const s = BUNDLE.snapshot;
  const presets = [];
  const hasIot = s.interfaces.find((i) => i.name.toLowerCase().includes('iot'));
  const hasSrv = s.interfaces.find((i) => i.name.toLowerCase().includes('server'));
  const hasMgmt = s.interfaces.find((i) => i.name.toLowerCase().includes('mgmt'));
  if (hasIot && hasSrv) {
    presets.push({ label: 'IoT → Servers :443 (RFC1918 block)', iface: hasIot.id, src: sampleIpForZone(hasIot.id), dst: sampleIpForZone(hasSrv.id), proto: 'tcp', port: 443 });
  }
  if (hasIot && hasMgmt) {
    presets.push({ label: 'IoT → DNS :53 (Floating pass)', iface: hasIot.id, src: sampleIpForZone(hasIot.id), dst: '10.0.10.2', proto: 'udp', port: 53 });
  }
  if (hasMgmt) {
    presets.push({ label: 'LAN → MGMT SSH :22 (Shadowed test)', iface: 'lan', src: sampleIpForZone('lan'), dst: sampleIpForZone(hasMgmt.id), proto: 'tcp', port: 22 });
  }
  if (s.nat_rules.length) {
    const n = s.nat_rules[0];
    presets.push({ label: `WAN NAT :${n.dst_port || 443} (${n.description || 'Port Forward'})`, iface: n.interface, src: '8.8.8.8', dst: sampleIpForZone('wan'), proto: n.protocol || 'tcp', port: parseInt(n.dst_port || '443', 10) });
  } else {
    presets.push({ label: 'WAN → Firewall :443', iface: 'wan', src: '198.51.100.25', dst: sampleIpForZone('wan'), proto: 'tcp', port: 443 });
    presets.push({ label: 'LAN → Internet :443', iface: 'lan', src: sampleIpForZone('lan'), dst: '1.1.1.1', proto: 'tcp', port: 443 });
  }
  window._SIM_PRESETS = presets;
  el.innerHTML = presets
    .map((p, idx) => `<button type="button" class="btn btn-sm" style="justify-content:flex-start; text-align:left;" data-sim-preset="${idx}">▶ ${escHtml(p.label)}</button>`)
    .join('');
}

function ensureInitialSim() {
  if (SIM_INITIALIZED) return;
  const presets = window._SIM_PRESETS || [];
  if (presets.length > 0) {
    SIM_INITIALIZED = true;
    applySimPreset(presets[0]);
  }
}

function applySimPreset(p) {
  document.getElementById('simIface').value = p.iface;
  document.getElementById('simSrc').value = p.src;
  document.getElementById('simDst').value = p.dst;
  document.getElementById('simProto').value = p.proto;
  document.getElementById('simPort').value = p.port || '';
  runSim();
}

function prefillSimFromZones(srcZ, dstZ, port) {
  SIM_INITIALIZED = true;
  switchTabByName('sim');
  if (zoneObj(srcZ)) document.getElementById('simIface').value = srcZ;
  document.getElementById('simSrc').value = sampleIpForZone(srcZ);
  document.getElementById('simDst').value = sampleIpForZone(dstZ);
  document.getElementById('simProto').value = port === 53 ? 'udp' : 'tcp';
  document.getElementById('simPort').value = port || 443;
  runSim();
}

function prefillSimFromRule(ruleId) {
  const r = BUNDLE?.snapshot?.rules?.find((x) => x.id === ruleId);
  if (!r) return;
  SIM_INITIALIZED = true;
  const iface = r.interface.split(',')[0].trim();
  const srcIp = /^\d+\./.test(r.src) ? r.src.split('/')[0] : sampleIpForZone(iface === 'floating' ? 'lan' : iface);
  const dstExpanded = expandAliasValues(r.dst);
  const dstIp = /^\d+\./.test(r.dst) ? r.dst.split('/')[0] : dstExpanded[0] ? dstExpanded[0].split('/')[0] : sampleIpForZone(r.dst);
  const portExp = r.dst_port ? expandAliasValues(r.dst_port) : [];
  const port = r.dst_port && /^\d+$/.test(r.dst_port) ? parseInt(r.dst_port, 10) : portExp[0] && /^\d+$/.test(portExp[0]) ? parseInt(portExp[0], 10) : 443;
  switchTabByName('sim');
  if (zoneObj(iface)) document.getElementById('simIface').value = iface;
  document.getElementById('simSrc').value = srcIp;
  document.getElementById('simDst').value = dstIp;
  document.getElementById('simProto').value = r.protocol === 'udp' || r.protocol === 'icmp' ? r.protocol : 'tcp';
  document.getElementById('simPort').value = port;
  runSim();
}

async function runSim() {
  const btn = document.getElementById('btnRunSim');
  const out = document.getElementById('simOutput');
  const portVal = document.getElementById('simPort').value.trim();
  const payload = {
    ingress_interface: document.getElementById('simIface').value,
    src_ip: document.getElementById('simSrc').value.trim(),
    dst_ip: document.getElementById('simDst').value.trim(),
    protocol: document.getElementById('simProto').value,
    dst_port: portVal ? parseInt(portVal, 10) : null,
    src_port: null,
  };
  if (btn) btn.disabled = true;
  if (out) out.innerHTML = '<div class="skel-stack"><div class="skeleton-line"></div><div class="skeleton-line" style="width:65%"></div></div>';
  try {
    const res = await apiFetch('/api/simulate', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      out.innerHTML = `<div class="form-err" role="alert">${escHtml(await res.text())}</div>`;
      return;
    }
    const d = await res.json();
    LAST_SIM = { data: d, payload };
    renderSimResult(d, payload);
  } catch (err) {
    out.innerHTML = `<div class="form-err" role="alert">Simulation failed: ${escHtml(err?.message || 'network timeout')}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}
window.runSim = runSim;

function renderSimResult(d, payload) {
  const out = document.getElementById('simOutput');
  if (!out) return;
  const tok = window.getThemeTokens();
  const isPass = d.decision === 'pass';
  const matchedStep = d.trace.find((t) => t.matched);
  const hitFloat = matchedStep && matchedStep.floating;
  const hitIface = matchedStep && !matchedStep.floating;
  const hitNat = !!d.nat_match;

  const stages = [
    { lbl: zoneShort(payload.ingress_interface), sub: payload.src_ip, active: true, color: tok.cobalt },
    { lbl: 'NAT / RDR', sub: hitNat ? `→ ${d.nat_match.rewritten_dst}` : 'No rewrite', active: hitNat, color: tok.vpn },
    { lbl: 'Floating Rules', sub: hitFloat ? `Matched #${matchedStep.order}` : 'Checked', active: hitFloat, color: isPass ? tok.allow : tok.block },
    { lbl: 'Interface Rules', sub: hitIface ? `Matched #${matchedStep.order}` : hitFloat ? 'Skipped (quick)' : 'No match', active: hitIface, color: isPass ? tok.allow : tok.block },
    { lbl: String(d.decision).toUpperCase(), sub: d.implicit_default ? 'Default deny' : `Rule #${matchedStep?.order || '-'}`, active: true, color: isPass ? tok.allow : tok.block },
  ];

  const pipeSvg = `<svg role="img" aria-label="Packet evaluation pipeline" viewBox="0 0 920 92" style="width:100%; height:92px; display:block;">
    ${stages
      .map((st, i) => {
        const x = 14 + i * 182;
        const arrow =
          i < stages.length - 1
            ? `<line x1="${x + 154}" y1="46" x2="${x + 182}" y2="46" stroke="${st.active ? st.color : tok.muted}" stroke-opacity="${st.active ? '0.9' : '0.4'}" stroke-width="2" stroke-dasharray="4 3"/>`
            : '';
        return `${arrow}<g transform="translate(${x},14)">
          <rect width="154" height="64" rx="8" fill="${st.active ? tok.nodeFocusBg : tok.nodeBg}" stroke="${st.active ? st.color : tok.borderStrong}" stroke-width="${st.active ? 1.8 : 1}"/>
          <text x="77" y="27" text-anchor="middle" fill="${st.active ? st.color : tok.muted}" font-size="11.5" font-weight="600">${escHtml(st.lbl)}</text>
          <text x="77" y="47" text-anchor="middle" fill="${tok.text}" font-size="10" font-family="${escHtml(tok.mono)}">${escHtml(st.sub)}</text>
        </g>`;
      })
      .join('')}
  </svg>`;

  const trace = [...d.trace].sort((a, b) => {
    const col = TRACE_SORT.col;
    if (col === 'order') return (a.order - b.order) * TRACE_SORT.dir;
    if (col === 'matched') return ((a.matched ? 1 : 0) - (b.matched ? 1 : 0)) * TRACE_SORT.dir;
    return String(a[col] ?? '').localeCompare(String(b[col] ?? '')) * TRACE_SORT.dir;
  });

  const rows = trace
    .map(
      (t) => `<tr class="clickable-row ${t.matched ? 'trace-match' : ''}" data-jump-rule="${escHtml(t.rule_id)}" tabindex="0" title="Inspect rule in Rules & Audit">
        <td data-label="Order">#${escHtml(t.order)}</td>
        <td data-label="Zone">${t.floating ? 'FLT (' + escHtml(t.interface) + ')' : escHtml(zoneShort(t.interface))}</td>
        <td data-label="Action"><span class="badge b-${escHtml(t.action)}">${escHtml(t.action)}</span></td>
        <td data-label="Result">${t.matched ? '<strong class="text-accent" style="font-weight:600;">MATCH</strong>' : 'skip'}</td>
        <td data-label="Reason" class="col-desc">${escHtml(t.reason)} — ${escHtml(t.description)}</td>
      </tr>`,
    )
    .join('');

  out.innerHTML = `
    <div class="verdict ${isPass ? 'pass' : 'block'}">
      <div><div class="text-muted" style="font-size:10.5px; text-transform:uppercase; letter-spacing:0.06em;">Packet Decision</div><div class="mono" style="font-size:20px; font-weight:600;">${escHtml(d.decision.toUpperCase())}</div></div>
      <div style="text-align:right; font-size:12.5px;">${escHtml(d.matched_description)}</div>
    </div>
    <div class="pipe-box">${pipeSvg}</div>
    <div style="overflow-x:auto;"><table class="data" aria-label="Rule evaluation trace">
      <thead><tr>
        <th aria-sort="none" data-tsort="order"><button type="button" class="sort-btn" data-sort-col="order" data-sort-group="trace">Order<span class="sort-ind" aria-hidden="true"></span></button></th>
        <th aria-sort="none" data-tsort="interface"><button type="button" class="sort-btn" data-sort-col="interface" data-sort-group="trace">Zone<span class="sort-ind" aria-hidden="true"></span></button></th>
        <th aria-sort="none" data-tsort="action"><button type="button" class="sort-btn" data-sort-col="action" data-sort-group="trace">Action<span class="sort-ind" aria-hidden="true"></span></button></th>
        <th aria-sort="none" data-tsort="matched"><button type="button" class="sort-btn" data-sort-col="matched" data-sort-group="trace">Result<span class="sort-ind" aria-hidden="true"></span></button></th>
        <th class="th-plain">Trace (click to inspect rule)</th>
      </tr></thead>
      <tbody>${rows}</tbody>
    </table></div>
  `;
  updateSortHeaders('data-tsort', TRACE_SORT);
}

// ---- Rules & Audit ----
function renderRulesSummary(s) {
  const el = document.getElementById('rulesSummaryCharts');
  if (!el) return;
  const userRules = s.rules.filter((r) => !r.automatic);
  const passN = userRules.filter((r) => r.enabled && r.action === 'pass').length;
  const blockN = userRules.filter((r) => r.enabled && r.action !== 'pass').length;
  const disN = userRules.filter((r) => !r.enabled).length;
  const tot = Math.max(1, userRules.length);

  const byZone = {};
  userRules.forEach((r) => {
    const k = r.floating ? 'Floating' : zoneShort(r.interface);
    byZone[k] = (byZone[k] || 0) + 1;
  });
  const maxZ = Math.max(1, ...Object.values(byZone));
  const zoneBars = Object.entries(byZone)
    .sort((x, y) => y[1] - x[1])
    .slice(0, 8)
    .map(
      ([k, v]) => `
    <div style="display:flex; align-items:center; gap:6px; font-size:11px;" class="mono">
      <span class="text-muted" style="min-width:80px; text-align:right; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escHtml(k)}</span>
      <div style="flex:1; height:6px; background:var(--raised); border-radius:3px; overflow:hidden;"><div style="width:${Math.round((v / maxZ) * 100)}%; height:100%; background:var(--accent);"></div></div>
      <span style="min-width:18px;">${v}</span>
    </div>`,
    )
    .join('');

  el.innerHTML = `
    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:14px; align-items:center;">
      <div>
        <div class="mono" style="display:flex; justify-content:space-between; font-size:11px; margin-bottom:5px;">
          <span class="text-allow">Pass: ${passN}</span>
          <span class="text-block">Block: ${blockN}</span>
          <span class="text-muted">Disabled: ${disN}</span>
        </div>
        <div class="dist-bar">
          <div style="width:${(passN / tot) * 100}%; background:var(--allow);"></div>
          <div style="width:${(blockN / tot) * 100}%; background:var(--block);"></div>
          <div style="width:${(disN / tot) * 100}%; background:var(--muted);"></div>
        </div>
      </div>
      <div style="display:grid; grid-template-columns: 1fr 1fr; gap:4px 12px;">${zoneBars}</div>
    </div>`;
}

function profileDisplayLabel(prof) {
  if (prof === 'pci_dss') return 'pci_dss (heuristic subset)';
  return prof;
}

function renderAudit(a) {
  const box = document.getElementById('auditBox');
  if (!box) return;
  const profLabel = profileDisplayLabel(a.profile);
  if (!a.findings.length) {
    box.innerHTML = `<div style="padding:8px 12px; border-radius:8px; background:var(--allow-soft); border:1px solid var(--allow); color:var(--allow); font-size:12px;">No rule hygiene or compliance issues detected under <strong style="font-weight:600;">${escHtml(profLabel)}</strong>.</div>`;
    return;
  }
  box.innerHTML =
    `<h2 class="insp-sec">Audit Findings (${a.findings.length} · ${a.accepted_count || 0} accepted · ${escHtml(profLabel)})</h2><div class="audit-grid">` +
    a.findings
      .map((f) => {
        const actionBtn = f.accepted
          ? `<button type="button" class="btn btn-sm btn-hold" data-hold-action="revoke-acceptance" data-hold-id="${escHtml(f.acceptance_id)}" title="Hold 0.7s to revoke acceptance"><span>Revoke</span></button>`
          : `<button type="button" class="btn btn-sm" data-accept-rule="${escHtml(f.rule_id)}" data-accept-code="${escHtml(f.code)}" data-accept-title="${escHtml(f.title)}">Accept Risk</button>`;
        const accLine = f.accepted
          ? `<div class="text-accent" style="font-size:10.5px; margin-top:3px;">ACCEPTED: ${escHtml(f.acceptance_reason || '')}${f.acceptance_expires ? ' (exp ' + escHtml(f.acceptance_expires) + ')' : ''}</div>`
          : '';
        return `<div class="flow-row audit-card ${f.accepted ? 'accepted' : ''}">
          <button type="button" class="audit-jump-btn" data-jump-rule="${escHtml(f.rule_id)}" data-shadow-id="${escHtml(f.shadowed_by || '')}">
            <span class="badge ${f.accepted ? 'b-accepted' : 'b-' + escHtml(String(f.severity).toLowerCase())}">${f.accepted ? 'ACCEPTED' : escHtml(f.severity)}</span>
            <span style="display:block; min-width:0;">
              <span style="display:block; font-size:12px; font-weight:600;">${escHtml(f.title)} <span class="text-muted mono" style="font-size:10.5px; font-weight:400;">[${escHtml(zoneShort(f.interface))}]</span></span>
              <span class="text-secondary" style="display:block; font-size:11.5px;">${escHtml(f.detail)}</span>
              ${accLine}
            </span>
          </button>
          <span style="flex-shrink:0;">${actionBtn}</span>
        </div>`;
      })
      .join('') +
    '</div>';
}

function openAcceptRiskModal(ruleId, code, title) {
  if (!BUNDLE) return;
  PENDING_ACCEPT = { ruleId, code };
  document.getElementById('acceptRiskMeta').textContent = `${code} on rule ${ruleId} — ${title}`;
  document.getElementById('accReason').value = '';
  document.getElementById('accErr').textContent = '';
  openModal('acceptRiskDialog');
}

async function submitAcceptRisk(ev) {
  ev.preventDefault();
  if (!PENDING_ACCEPT) return;
  const reason = document.getElementById('accReason').value.trim();
  const errEl = document.getElementById('accErr');
  if (!reason) {
    errEl.textContent = 'Please enter a justification reason.';
    return;
  }
  const btn = document.getElementById('btnAcceptSubmit');
  btn.disabled = true;
  errEl.textContent = '';
  try {
    const res = await apiFetch('/api/acceptances', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        hostname: BUNDLE?.snapshot?.hostname || '',
        rule_id: PENDING_ACCEPT.ruleId,
        finding_code: PENDING_ACCEPT.code,
        reason,
        accepted_by: document.getElementById('accBy').value.trim() || 'admin',
        expires_at: document.getElementById('accExpires').value.trim() || null,
      }),
    });
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    const dlg = document.getElementById('acceptRiskDialog');
    const prevTrigger = dlg ? LAST_FOCUS_BY_DIALOG.get(dlg) : null;
    closeModal('acceptRiskDialog');
    showToast('Risk acceptance saved.', 'ok');
    await loadCurrent();
    if ((!document.activeElement || document.activeElement === document.body) && (!prevTrigger || !prevTrigger.isConnected)) {
      focusAcceptRiskFallback();
    }
  } catch (err) {
    errEl.textContent = err?.message || 'Request failed';
  } finally {
    btn.disabled = false;
  }
}

async function revokeAcceptance(id, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/acceptances/${id}`, { method: 'DELETE', headers: csrfHeaders() });
    if (!res.ok) {
      showToast(`Revoke failed: ${await res.text()}`, 'error');
      return;
    }
    showToast('Risk acceptance revoked.', 'ok');
    loadCurrent();
  } catch (err) {
    showToast(`Revoke error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ---- What-If & Safe-to-Prune ----
function toggleWhatIfMode() {
  if (!BUNDLE) return;
  WHATIF_ACTIVE = !WHATIF_ACTIVE;
  const btn = document.getElementById('btnWhatIf');
  const ban = document.getElementById('whatIfBanner');
  if (WHATIF_ACTIVE) {
    WHATIF_RULES = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
    WHATIF_DELTA = null;
    btn.classList.add('btn-primary');
    ban.classList.remove('hidden');
    renderWhatIfBanner();
  } else {
    WHATIF_RULES = null;
    WHATIF_DELTA = null;
    btn.classList.remove('btn-primary');
    ban.classList.add('hidden');
  }
  renderRules();
}

function resetWhatIf() {
  if (!WHATIF_ACTIVE) return;
  WHATIF_RULES = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
  WHATIF_DELTA = null;
  renderWhatIfBanner();
  renderRules();
}

async function whatIfToggleRule(ruleId) {
  if (!WHATIF_RULES) return;
  const r = WHATIF_RULES.find((x) => x.id === ruleId);
  if (!r) return;
  r.enabled = !r.enabled;
  await evalWhatIf();
}

async function whatIfMoveRule(ruleId, dir) {
  if (!WHATIF_RULES) return;
  const idx = WHATIF_RULES.findIndex((x) => x.id === ruleId);
  const tgt = idx + dir;
  if (idx < 0 || tgt < 0 || tgt >= WHATIF_RULES.length) return;
  const tmp = WHATIF_RULES[idx];
  WHATIF_RULES[idx] = WHATIF_RULES[tgt];
  WHATIF_RULES[tgt] = tmp;
  WHATIF_RULES.forEach((r, i) => { r.order = i + 1; });
  await evalWhatIf();
}

async function whatIfDeleteRule(ruleId) {
  if (!WHATIF_RULES) return;
  WHATIF_RULES = WHATIF_RULES.filter((x) => x.id !== ruleId);
  WHATIF_RULES.forEach((r, i) => { r.order = i + 1; });
  await evalWhatIf();
}

function triggerXmlDownload(xml, filename) {
  const blob = new Blob([xml], { type: 'application/xml' });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = filename || 'config-gateview-patched.xml';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function exportPatchedXml() {
  if (!WHATIF_RULES) return;
  try {
    const res = await apiFetch('/api/xml/export', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ rules: WHATIF_RULES }),
    });
    if (!res.ok) {
      showToast(`XML export failed: ${await res.text()}`, 'error');
      return;
    }
    const data = await res.json();
    if (data.warnings && data.warnings.length > 0) {
      PENDING_XML_DOWNLOAD = { xml: data.xml, filename: data.filename };
      document.getElementById('xmlWarnList').innerHTML = data.warnings
        .map((w) => `<li>${escHtml(w)}</li>`)
        .join('');
      openModal('xmlWarnDialog');
      return;
    }
    triggerXmlDownload(data.xml, data.filename);
    showToast('Patched config.xml downloaded.', 'ok');
  } catch (err) {
    showToast(`XML export error: ${err?.message || 'timeout'}`, 'error');
  }
}

async function evalWhatIf() {
  try {
    const res = await apiFetch('/api/whatif', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ profile: COMPLIANCE_PROFILE, rules: WHATIF_RULES }),
    });
    if (res.ok) WHATIF_DELTA = await res.json();
    else showToast(`What-If error: ${await res.text()}`, 'error');
  } catch (err) {
    showToast(`What-If timeout: ${err?.message || 'error'}`, 'error');
  }
  renderWhatIfBanner();
  renderRules();
}

function renderWhatIfBanner() {
  const ban = document.getElementById('whatIfBanner');
  if (!ban) return;
  const exportBtn =
    BUNDLE && BUNDLE.has_raw_xml
      ? '<button type="button" class="btn btn-sm btn-primary" data-action="export-xml">Export Patched XML</button>'
      : '<button type="button" class="btn btn-sm" disabled title="Upload a config.xml backup to enable XML export">Export XML (no raw XML)</button>';
  if (!WHATIF_DELTA) {
    ban.innerHTML = `<div style="font-size:12px;"><strong class="text-vpn" style="font-weight:600;">WHAT-IF SANDBOX</strong> — Toggle, reorder, or remove rules in memory to preview impact.</div>
      <div class="subbar-group">${exportBtn}<button type="button" class="btn btn-sm" data-action="reset-whatif">Reset</button></div>`;
    return;
  }
  const d = WHATIF_DELTA;
  const diff = d.score_after - d.score_before;
  const diffCls = diff > 0 ? 'text-allow' : diff < 0 ? 'text-block' : 'text-muted';
  const matTxt = d.matrix_deltas.length
    ? d.matrix_deltas.slice(0, 3).map((m) => `${zoneShort(m.src_zone)}→${zoneShort(m.dst_zone)}: ${m.before}→${m.after}`).join(' · ')
    : 'No matrix cells flipped';
  ban.innerHTML = `<div class="mono" style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; font-size:11.5px;">
    <strong class="text-vpn" style="font-weight:600;">DELTA</strong>
    <span>Score: ${d.score_before} → <strong class="${diffCls}" style="font-weight:600;">${d.score_after} (${diff >= 0 ? '+' : ''}${diff})</strong></span>
    <span class="text-allow">Resolved: ${d.findings_resolved.length}</span>
    <span class="text-block">Added: ${d.findings_added.length}</span>
    <span class="text-cobalt">${escHtml(matTxt)}</span>
  </div>
  <div class="subbar-group">${exportBtn}<button type="button" class="btn btn-sm" data-action="reset-whatif">Reset</button></div>`;
}

function togglePruneMode() {
  if (!BUNDLE) return;
  PRUNE_ONLY = !PRUNE_ONLY;
  document.getElementById('btnPrune').classList.toggle('btn-primary', PRUNE_ONLY);
  const ban = document.getElementById('pruneBanner');
  ban.classList.toggle('hidden', !PRUNE_ONLY);
  if (PRUNE_ONLY) {
    const pruneIds = getPruneRuleIds();
    ban.innerHTML = `<span><strong class="text-warn" style="font-weight:600;">Safe-to-Prune:</strong> ${pruneIds.size} shadowed, duplicate, disabled, or zero-hit rules.</span>
      <button type="button" class="btn btn-sm" id="btnCopyPrune" data-action="copy-prune">Copy Cleanup Checklist</button>`;
  }
  renderRules();
}

function getPruneRuleIds() {
  const codes = new Set(['SHADOWED_RULE', 'DUPLICATE_RULE', 'DISABLED_RULE', 'ZERO_HIT_RULE']);
  return new Set((BUNDLE?.audit?.findings || []).filter((f) => codes.has(f.code)).map((f) => f.rule_id));
}

async function copyPruneChecklist() {
  if (!BUNDLE) return;
  const ids = getPruneRuleIds();
  const lines = BUNDLE.snapshot.rules
    .filter((r) => ids.has(r.id))
    .map((r) => `- [ ] Rule #${r.order} [${r.interface}] ${r.action.toUpperCase()} ${r.src} -> ${r.dst}${r.dst_port ? ':' + r.dst_port : ''} (${r.description || 'no descr'})`);
  const btn = document.getElementById('btnCopyPrune');
  try {
    await navigator.clipboard.writeText(`# Gateview Safe-to-Prune Checklist (${BUNDLE.snapshot.hostname})\n` + lines.join('\n'));
    if (btn) {
      btn.textContent = 'Copied';
      setTimeout(() => { if (btn.isConnected) btn.textContent = 'Copy Cleanup Checklist'; }, 1600);
    }
    announceStatus('Cleanup checklist copied to clipboard.');
  } catch (e) {
    showToast('Clipboard access unavailable.', 'warn');
  }
}

// ---- Sort Headers (aria-sort) ----
function updateSortHeaders(attr, state) {
  document.querySelectorAll(`th[${attr}]`).forEach((th) => {
    const active = th.getAttribute(attr) === state.col;
    th.setAttribute('aria-sort', active ? (state.dir === 1 ? 'ascending' : 'descending') : 'none');
    const ind = th.querySelector('.sort-ind');
    if (ind) ind.textContent = active ? (state.dir === 1 ? '▲' : '▼') : '';
  });
}

function renderRules() {
  if (!BUNDLE) return;
  const q = document.getElementById('ruleSearch').value.toLowerCase();
  const ifaceF = document.getElementById('ruleIfaceFilter').value.toLowerCase();
  const showAuto = document.getElementById('showAuto').checked;
  const sourceRules = WHATIF_ACTIVE && WHATIF_RULES ? WHATIF_RULES : BUNDLE.snapshot.rules;
  const pruneIds = PRUNE_ONLY ? getPruneRuleIds() : null;
  const rules = sourceRules.filter((r) => {
    if (!showAuto && r.automatic) return false;
    if (pruneIds && !pruneIds.has(r.id)) return false;
    if (ifaceF && !r.interface.toLowerCase().split(',').map((x) => x.trim()).includes(ifaceF)) return false;
    if (q) {
      const hay = `${r.interface} ${r.src} ${r.dst} ${r.dst_port || ''} ${r.protocol} ${r.description}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const valOf = (r, col) => {
    if (col === 'order') return r.order;
    if (col === 'hits') return r.stats ? r.stats.packets : -1;
    if (col === 'interface') return r.floating ? 'floating' : zoneShort(r.interface).toLowerCase();
    if (col === 'dst_port') return `${r.protocol}/${r.dst_port || ''}`;
    return String(r[col] ?? '').toLowerCase();
  };
  rules.sort((a, b) => {
    const va = valOf(a, RULE_SORT.col);
    const vb = valOf(b, RULE_SORT.col);
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * RULE_SORT.dir;
    return String(va).localeCompare(String(vb), undefined, { numeric: true }) * RULE_SORT.dir;
  });
  updateSortHeaders('data-sort', RULE_SORT);
  const maxPkts = Math.max(1, ...rules.map((r) => (r.stats ? r.stats.packets : 0)));
  document.getElementById('rulesTbody').innerHTML =
    rules
      .map((r) => {
        const pkts = r.stats ? r.stats.packets : null;
        const pct = pkts != null ? Math.min(100, Math.round((pkts / maxPkts) * 100)) : 0;
        const hitHtml = pkts != null ? `<span class="bar-bg"><span class="bar-fill" style="width:${pct}%"></span></span>${pkts}` : '-';
        const ifLabel = r.floating ? r.interface.split(',').map((x) => zoneShort(x.trim())).join(', ') : zoneShort(r.interface);
        const portCell = r.dst_port ? renderEndpointCell(r.dst_port, false) : '*';
        const toggleChk = WHATIF_ACTIVE
          ? `<input type="checkbox" ${r.enabled ? 'checked' : ''} data-whatif-toggle="${escHtml(r.id)}" aria-label="Enable rule ${escHtml(r.order)} in sandbox" style="margin-right:6px; vertical-align:middle;" />`
          : '';
        // Max 3 inline icon buttons + overflow menu for secondary/destructive actions
        const actionBtns = WHATIF_ACTIVE
          ? `<button type="button" class="btn btn-icon-sm" data-whatif-move="${escHtml(r.id)}" data-move-dir="-1" aria-label="Move rule ${escHtml(r.order)} up" title="Move up">↑</button>
             <button type="button" class="btn btn-icon-sm" data-whatif-move="${escHtml(r.id)}" data-move-dir="1" aria-label="Move rule ${escHtml(r.order)} down" title="Move down">↓</button>
             <button type="button" class="btn btn-icon-sm" data-rule-menu="${escHtml(r.id)}" aria-haspopup="menu" aria-expanded="false" aria-label="More actions for rule ${escHtml(r.order)}" title="More actions">⋯</button>`
          : `<button type="button" class="btn btn-sm" data-sim-rule="${escHtml(r.id)}" title="Simulate matching packet">Test</button>`;

        return `<tr id="rule-row-${escHtml(r.id)}" class="${r.enabled ? '' : 'rule-disabled'}">
          <td data-label="#"><span class="cell-val">${toggleChk}${escHtml(r.order)}${r.floating ? '<span class="chip">FLT</span>' : ''}${r.automatic ? '<span class="chip">AUTO</span>' : ''}</span></td>
          <td data-label="Action"><span class="badge b-${escHtml(r.action)}">${escHtml(r.action)}</span></td>
          <td data-label="Zone">${escHtml(ifLabel)}</td>
          <td data-label="Source">${renderEndpointCell(r.src, r.src_not)}</td>
          <td data-label="Destination">${renderEndpointCell(r.dst, r.dst_not)}</td>
          <td data-label="Proto / Port">${escHtml(r.protocol)}/${portCell}</td>
          <td data-label="Hits">${hitHtml}</td>
          <td data-label="Description" class="col-desc">${escHtml(r.description || '-')}</td>
          <td data-label="Actions"><span class="row-actions">${actionBtns}</span></td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="9" class="text-muted" style="text-align:center; padding:22px;">No rules match the current filter.</td></tr>';
}

function openRuleOverflowMenu(ruleId, triggerBtn) {
  const menu = document.getElementById('rowActionMenu');
  if (!menu) return;
  closeMenus();
  OPEN_MENU_TRIGGER = triggerBtn;
  triggerBtn.setAttribute('aria-expanded', 'true');
  menu.innerHTML = `
    <button type="button" class="menu-item" role="menuitem" data-sim-rule="${escHtml(ruleId)}" data-close-menus="1">Test Packet</button>
    <button type="button" class="menu-item menu-item-danger" role="menuitem" data-whatif-delete="${escHtml(ruleId)}" data-close-menus="1">Remove from Sandbox</button>
  `;
  const rect = triggerBtn.getBoundingClientRect();
  positionFloatingEl(menu, rect.right, rect.bottom + 4, true);
  menu.querySelector('button')?.focus();
}

function openFleetOverflowMenu(targetId, triggerBtn) {
  const menu = document.getElementById('rowActionMenu');
  if (!menu) return;
  closeMenus();
  OPEN_MENU_TRIGGER = triggerBtn;
  triggerBtn.setAttribute('aria-expanded', 'true');
  menu.innerHTML = `
    <button type="button" class="menu-item menu-item-danger btn-hold" role="menuitem" data-hold-action="delete-target" data-hold-id="${escHtml(targetId)}" aria-label="Hold to delete fleet target ${escHtml(targetId)}"><span>Hold to Delete</span></button>
  `;
  const rect = triggerBtn.getBoundingClientRect();
  positionFloatingEl(menu, rect.right, rect.bottom + 4, true);
  menu.querySelector('button')?.focus();
}

function jumpToRule(ruleId, shadowId = '') {
  switchTabByName('rules');
  const ruleObj = BUNDLE?.snapshot?.rules?.find((x) => x.id === ruleId);
  if (ruleObj?.automatic) {
    const showAutoEl = document.getElementById('showAuto');
    if (showAutoEl) showAutoEl.checked = true;
  }
  if (PRUNE_ONLY && !getPruneRuleIds().has(ruleId)) {
    PRUNE_ONLY = false;
    document.getElementById('btnPrune')?.classList.remove('btn-primary');
    document.getElementById('pruneBanner')?.classList.add('hidden');
  }
  document.getElementById('ruleSearch').value = '';
  document.getElementById('ruleIfaceFilter').value = '';
  renderRules();
  document.querySelectorAll('tr.hl-rule, tr.hl-shadow').forEach((el) => el.classList.remove('hl-rule', 'hl-shadow'));
  const target = document.getElementById(`rule-row-${ruleId}`);
  const reduced = window.reducedMotionMql ? window.reducedMotionMql.matches : false;
  if (target) {
    target.classList.add('hl-rule');
    target.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' });
  }
  if (shadowId) {
    document.getElementById(`rule-row-${shadowId}`)?.classList.add('hl-shadow');
  }
}

function filterByNode(id) {
  if (id === 'any') return;
  document.getElementById('ruleIfaceFilter').value = id;
  switchTabByName('rules');
  renderRules();
}

// ---- Aliases & NAT Drawer (Theme Reactive!) ----
function renderAliasNatContent() {
  if (!BUNDLE) return;
  const tok = window.getThemeTokens();
  const s = BUNDLE.snapshot;
  const aliases = Object.values(s.aliases);
  const aliasHtml =
    aliases
      .map((a) => {
        const exp = expandAliasValues(a.name);
        return `<div class="flow-row">
          <div style="display:flex; justify-content:space-between; margin-bottom:4px; gap:8px;"><strong>${escHtml(a.name)}</strong><span class="chip">${escHtml(a.alias_type)}</span></div>
          <div class="text-muted" style="font-size:11px; margin-bottom:5px;">${escHtml(a.description || '-')}</div>
          <div>${a.values.map((v) => `<span class="chip">${escHtml(v)}</span>`).join('')}</div>
          ${exp.join(',') !== a.values.join(',') ? `<div class="text-accent" style="margin-top:5px; font-size:10.5px;">Expanded: ${escHtml(exp.join(', '))}</div>` : ''}
        </div>`;
      })
      .join('') || '<div class="text-muted" style="font-size:12px;">No aliases defined.</div>';

  const natHtml =
    s.nat_rules
      .map(
        (n) => `<div class="flow-row">
          <div style="display:flex; justify-content:space-between; margin-bottom:4px; gap:8px;">
            <strong class="mono">${escHtml(zoneShort(n.interface))}:${escHtml(n.dst_port || '*')} → ${escHtml(n.target)}:${escHtml(n.local_port || '*')}</strong>
            <span class="chip">${escHtml(n.protocol)}</span>
          </div>
          <div class="text-muted" style="font-size:11.5px;">${escHtml(n.description || 'Port forward')}</div>
        </div>`,
      )
      .join('') || '<div class="text-muted" style="font-size:12px;">No NAT port-forward rules.</div>';

  const natSwimlaneSvg = s.nat_rules.length
    ? (() => {
        const rowH = 66;
        const H = 36 + s.nat_rules.length * rowH;
        const rowsSvg = s.nat_rules
          .map((n, idx) => {
            const y = 32 + idx * rowH;
            const hasFilter = s.rules.some(
              (r) =>
                r.enabled &&
                r.action === 'pass' &&
                r.interface.toLowerCase() === n.interface.toLowerCase() &&
                (r.dst_port === n.dst_port || r.dst_port === n.local_port || !r.dst_port),
            );
            const fCol = hasFilter ? tok.allow : tok.block;
            const fTxt = hasFilter ? 'FILTER PASS' : 'NO FILTER';
            return `<g transform="translate(0,${y})">
              <line x1="88" y1="22" x2="585" y2="22" stroke="${fCol}" stroke-opacity="0.55" stroke-width="1.6" stroke-dasharray="4 3"/>
              <rect x="8" y="4" width="82" height="36" rx="6" fill="${tok.nodeBg}" stroke="${tok.vpn}" stroke-width="1"/>
              <text x="49" y="25" text-anchor="middle" fill="${tok.text}" font-size="10" font-family="${escHtml(tok.mono)}">Internet</text>
              <rect x="118" y="4" width="114" height="36" rx="6" fill="${tok.nodeBg}" stroke="${tok.warn}" stroke-width="1"/>
              <text x="175" y="19" text-anchor="middle" fill="${tok.warn}" font-size="10" font-weight="600" font-family="${escHtml(tok.mono)}">${escHtml(zoneShort(n.interface))}:${escHtml(n.dst_port || '*')}</text>
              <text x="175" y="33" text-anchor="middle" fill="${tok.muted}" font-size="9" font-family="${escHtml(tok.mono)}">${escHtml(String(n.protocol).toUpperCase())}</text>
              <rect x="260" y="4" width="108" height="36" rx="6" fill="${tok.nodeBg}" stroke="${tok.cobalt}" stroke-width="1"/>
              <text x="314" y="19" text-anchor="middle" fill="${tok.cobalt}" font-size="9.5" font-weight="600">NAT RDR</text>
              <text x="314" y="33" text-anchor="middle" fill="${tok.muted}" font-size="9" font-family="${escHtml(tok.mono)}">→ :${escHtml(n.local_port || n.dst_port || '*')}</text>
              <rect x="396" y="4" width="96" height="36" rx="6" fill="${tok.nodeBg}" stroke="${fCol}" stroke-width="1.2"/>
              <text x="444" y="25" text-anchor="middle" fill="${fCol}" font-size="9.5" font-weight="600" font-family="${escHtml(tok.mono)}">${fTxt}</text>
              <rect x="518" y="4" width="136" height="36" rx="6" fill="${tok.nodeBg}" stroke="${tok.allow}" stroke-width="1"/>
              <text x="586" y="19" text-anchor="middle" fill="${tok.text}" font-size="10" font-weight="600" font-family="${escHtml(tok.mono)}">${escHtml(n.target)}</text>
              <text x="586" y="33" text-anchor="middle" fill="${tok.muted}" font-size="8.8">${escHtml((n.description || '').slice(0, 22))}</text>
            </g>`;
          })
          .join('');
        return `<div style="background:${tok.canvas}; border:1px solid ${tok.border}; border-radius:8px; padding:8px; margin-bottom:10px; overflow-x:auto;">
          <svg role="img" aria-label="NAT rewrite flow diagram" viewBox="0 0 662 ${H}" style="width:100%; height:${H}px; display:block;">
            <text x="49" y="18" text-anchor="middle" fill="${tok.muted}" font-size="9" font-weight="600">INGRESS</text>
            <text x="175" y="18" text-anchor="middle" fill="${tok.muted}" font-size="9" font-weight="600">WAN VIP</text>
            <text x="314" y="18" text-anchor="middle" fill="${tok.muted}" font-size="9" font-weight="600">REWRITE</text>
            <text x="444" y="18" text-anchor="middle" fill="${tok.muted}" font-size="9" font-weight="600">PF FILTER</text>
            <text x="586" y="18" text-anchor="middle" fill="${tok.muted}" font-size="9" font-weight="600">INTERNAL TARGET</text>
            ${rowsSvg}
          </svg>
        </div>`;
      })()
    : '';

  document.getElementById('aliasNatContent').innerHTML = `
    <div><h3 class="insp-sec">NAT &amp; Port-Forward Swimlane (${s.nat_rules.length})</h3>${natSwimlaneSvg}${natHtml}</div>
    <div><h3 class="insp-sec">Aliases (${aliases.length})</h3>${aliasHtml}</div>`;
}

function openAliasNatDrawer() {
  renderAliasNatContent();
  openModal('aliasNatDialog');
}

// ---- Fleet & Snapshots ----
function switchMspView(view) {
  const isFleet = view !== 'snaps';
  document.getElementById('mspViewFleet')?.classList.toggle('hidden', !isFleet);
  document.getElementById('mspViewSnaps')?.classList.toggle('hidden', isFleet);
  document.getElementById('mspFleetActions')?.classList.toggle('hidden', !isFleet);
  document.getElementById('mspDiffActions')?.classList.toggle('hidden', isFleet);
  document.querySelectorAll('#mspSubTabs [role="tab"]').forEach((t) => {
    const active = t.dataset.mspView === (isFleet ? 'fleet' : 'snaps');
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', active ? 'true' : 'false');
    t.tabIndex = active ? 0 : -1;
  });
}

async function loadSnapshots() {
  try {
    const res = await apiFetch('/api/snapshots');
    if (!res.ok) {
      showToast(`Failed loading snapshots: ${await res.text()}`, 'error');
      return;
    }
    SNAP_LIST = await res.json();
    renderSnapshotsTable();
    const opts = SNAP_LIST.map((s) => `<option value="${escHtml(s.id)}">#${escHtml(s.id)} ${escHtml(s.hostname)} (${escHtml(s.rule_count)}r)</option>`).join('');
    document.getElementById('diffA').innerHTML = opts;
    document.getElementById('diffB').innerHTML = opts;
    const hdrSel = document.getElementById('hdrSnapSelect');
    if (hdrSel) {
      hdrSel.innerHTML = opts;
      if (BUNDLE?.snapshot_id) hdrSel.value = String(BUNDLE.snapshot_id);
    }
    if (SNAP_LIST.length > 1) {
      document.getElementById('diffA').value = SNAP_LIST[1].id;
      document.getElementById('diffB').value = SNAP_LIST[0].id;
      runDiff();
    }
  } catch (err) {
    showToast(`Snapshot fetch error: ${err?.message || 'timeout'}`, 'error');
  }
}

function renderSnapshotsTable() {
  const sorted = [...SNAP_LIST].sort((a, b) => {
    const col = SNAP_SORT.col;
    const va = a[col];
    const vb = b[col];
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * SNAP_SORT.dir;
    return String(va ?? '').localeCompare(String(vb ?? ''), undefined, { numeric: true }) * SNAP_SORT.dir;
  });
  updateSortHeaders('data-ssort', SNAP_SORT);
  document.getElementById('snapTbody').innerHTML =
    sorted
      .map(
        (s) => `<tr>
          <td data-label="ID">#${escHtml(s.id)}</td>
          <td data-label="Client">${escHtml(s.client_name || '-')}</td>
          <td data-label="Hostname">${escHtml(s.hostname)}</td>
          <td data-label="Platform">${escHtml(s.platform)}</td>
          <td data-label="Source">${escHtml(s.source)}</td>
          <td data-label="Rules">${escHtml(s.rule_count)}</td>
          <td data-label="Captured">${escHtml(s.captured_at.slice(0, 19).replace('T', ' '))}</td>
          <td data-label="Actions"><span class="row-actions">
            <button type="button" class="btn btn-sm" data-select-snap="${escHtml(s.id)}">Load</button>
            <button type="button" class="btn btn-sm btn-danger btn-hold" data-hold-action="delete-snap" data-hold-id="${escHtml(s.id)}" title="Hold 0.7s to delete snapshot"><span>Delete</span></button>
          </span></td>
        </tr>`,
      )
      .join('') || '<tr><td colspan="8" class="text-muted" style="text-align:center; padding:18px;">No snapshots stored.</td></tr>';
}

async function selectSnap(id, goToTopo = false) {
  try {
    const res = await apiFetch(`/api/snapshots/${id}/select?profile=${encodeURIComponent(COMPLIANCE_PROFILE)}`, {
      method: 'POST',
      headers: csrfHeaders(),
    });
    if (!res.ok) {
      showToast(`Snapshot select failed: ${await res.text()}`, 'error');
      return;
    }
    BUNDLE = await res.json();
    SIM_INITIALIZED = false;
    renderAll();
    if (goToTopo) switchTabByName('topo');
    showToast(`Loaded snapshot #${id}.`, 'ok', 2200);
  } catch (err) {
    showToast(`Snapshot select error: ${err?.message || 'timeout'}`, 'error');
  }
}

async function deleteSnap(id, btn) {
  if (btn) btn.disabled = true;
  const wasActive = BUNDLE?.snapshot_id === id;
  try {
    const res = await apiFetch(`/api/snapshots/${id}`, { method: 'DELETE', headers: csrfHeaders() });
    if (!res.ok) {
      showToast(`Delete failed: ${await res.text()}`, 'error');
      return;
    }
    showToast(`Deleted snapshot #${id}.`, 'ok');
    await loadSnapshots();
    if (wasActive && SNAP_LIST.length > 0) {
      await selectSnap(SNAP_LIST[0].id);
    }
  } catch (err) {
    showToast(`Delete error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadFleetTargets() {
  try {
    const res = await apiFetch('/api/targets');
    if (!res.ok) return;
    FLEET_TARGETS = await res.json();
    renderFleetTable();
    const statusEl = document.getElementById('mspStatusMsg');
    if (statusEl) {
      statusEl.textContent = FLEET_TARGETS.length ? `${FLEET_TARGETS.length} target(s) enrolled` : 'No targets enrolled';
    }
  } catch (err) {
    showToast(`Fleet load error: ${err?.message || 'timeout'}`, 'error');
  }
}

function renderFleetTable() {
  const tbody = document.getElementById('fleetTbody');
  if (!tbody) return;
  const sorted = [...FLEET_TARGETS].sort((a, b) => {
    const col = FLEET_SORT.col;
    const va = a[col] ?? '';
    const vb = b[col] ?? '';
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * FLEET_SORT.dir;
    return String(va).localeCompare(String(vb), undefined, { numeric: true }) * FLEET_SORT.dir;
  });
  updateSortHeaders('data-fsort', FLEET_SORT);
  if (!sorted.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="text-muted" style="text-align:center; padding:24px;">No saved firewall targets yet. Click Add Target above.</td></tr>';
    return;
  }
  tbody.innerHTML = sorted
    .map((t) => {
      const scoreCls = t.last_score >= 85 ? 'text-allow' : t.last_score >= 60 ? 'text-warn' : 'text-block';
      const score = t.last_score != null ? `<strong class="${scoreCls}" style="font-weight:600;">${escHtml(t.last_score)}/100</strong>` : '-';
      const dCls = t.drift_status === 'clean' ? 'b-pass' : t.drift_status === 'drifted' ? 'b-medium' : t.drift_status === 'error' ? 'b-block' : 'b-info';
      const syncTxt = t.last_sync_at ? t.last_sync_at.slice(0, 19).replace('T', ' ') : 'Never';
      const detail = t.last_error ? t.last_error : t.drift_summary;
      return `<tr>
        <td data-label="Client"><strong style="font-weight:600;">${escHtml(t.client_name)}</strong></td>
        <td data-label="Site">${escHtml(t.site_name || '-')}</td>
        <td data-label="Endpoint" class="text-cobalt">${escHtml(t.url)}</td>
        <td data-label="Score">${score}</td>
        <td data-label="Findings">${t.last_findings != null ? escHtml(t.last_findings) : '-'}</td>
        <td data-label="Drift"><span class="badge ${dCls}">${escHtml(t.drift_status)}</span> <span class="text-muted" style="font-size:10.5px;">${escHtml(detail || '')}</span></td>
        <td data-label="Last Sync">${escHtml(syncTxt)}</td>
        <td data-label="Poll">${t.poll_interval_mins > 0 ? escHtml(t.poll_interval_mins) + 'm' : 'Manual'}</td>
        <td data-label="Actions"><span class="row-actions">
          <button type="button" class="btn btn-primary btn-sm" data-sync-target="${escHtml(t.id)}">Sync</button>
          ${t.last_snapshot_id ? `<button type="button" class="btn btn-sm" data-select-snap="${escHtml(t.last_snapshot_id)}" data-goto-topo="1">Load</button>` : ''}
          <button type="button" class="btn btn-icon-sm" data-fleet-menu="${escHtml(t.id)}" aria-haspopup="menu" aria-expanded="false" aria-label="More actions for ${escHtml(t.client_name)}" title="More actions">⋯</button>
        </span></td>
      </tr>`;
    })
    .join('');
}

async function submitAddTarget(ev) {
  ev.preventDefault();
  const errEl = document.getElementById('tgtErr');
  const btn = document.getElementById('btnTargetSubmit');
  errEl.textContent = '';
  btn.disabled = true;
  try {
    const res = await apiFetch('/api/targets', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        client_name: document.getElementById('tgtClient').value.trim(),
        site_name: document.getElementById('tgtSite').value.trim(),
        url: document.getElementById('tgtUrl').value.trim(),
        key_file: document.getElementById('tgtKeyFile').value.trim(),
        poll_interval_mins: parseInt(document.getElementById('tgtPoll').value || '60', 10),
        insecure_tls: document.getElementById('tgtInsecure').checked,
      }),
    });
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    closeModal('addTargetDialog');
    showToast('Fleet target added.', 'ok');
    loadFleetTargets();
  } catch (err) {
    errEl.textContent = err?.message || 'Request failed';
  } finally {
    btn.disabled = false;
  }
}

async function syncTargetNow(id, btn) {
  if (btn) btn.disabled = true;
  const st = document.getElementById('mspStatusMsg');
  st.textContent = `Syncing target #${id}...`;
  try {
    const res = await apiFetch(`/api/targets/${id}/sync`, { method: 'POST', headers: csrfHeaders() }, 20000);
    st.textContent = res.ok ? `Target #${id} synced` : `Sync failed: ${await res.text()}`;
    loadFleetTargets();
    loadSnapshots();
  } catch (err) {
    st.textContent = `Sync timeout: ${err?.message || 'error'}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function syncAllTargets() {
  const btn = document.getElementById('btnSyncAll');
  const st = document.getElementById('mspStatusMsg');
  if (btn) btn.disabled = true;
  st.textContent = 'Syncing all targets...';
  try {
    const res = await apiFetch('/api/targets/sync-all', { method: 'POST', headers: csrfHeaders() }, 30000);
    st.textContent = res.ok ? 'Fleet sync complete' : `Fleet sync error (${res.status})`;
    loadFleetTargets();
    loadSnapshots();
  } catch (err) {
    st.textContent = `Fleet sync timeout: ${err?.message || 'error'}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function deleteTargetNow(id, btn) {
  closeMenus();
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/targets/${id}`, { method: 'DELETE', headers: csrfHeaders() });
    if (!res.ok) {
      showToast(`Delete target failed: ${await res.text()}`, 'error');
      return;
    }
    showToast(`Deleted target #${id}.`, 'ok');
    loadFleetTargets();
  } catch (err) {
    showToast(`Delete error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ---- Alert Settings ----
async function openAlertModal() {
  const msg = document.getElementById('alMsg');
  msg.textContent = '';
  openModal('alertDialog');
  try {
    const res = await apiFetch('/api/alerts/config');
    if (res.ok) {
      const cfg = await res.json();
      document.getElementById('alEnabled').checked = !!cfg.enabled;
      document.getElementById('alType').value = cfg.webhook_type || 'ntfy';
      document.getElementById('alUrl').value = cfg.webhook_url || '';
      document.getElementById('alDrift').checked = !!cfg.alert_on_drift;
      document.getElementById('alHigh').checked = !!cfg.alert_on_high_finding;
    } else {
      msg.className = 'form-err';
      msg.textContent = `Failed loading settings: ${await res.text()}`;
    }
  } catch (err) {
    msg.className = 'form-err';
    msg.textContent = err?.message || 'timeout';
  }
}

function resetAlertDefaults() {
  document.getElementById('alEnabled').checked = false;
  document.getElementById('alType').value = 'ntfy';
  document.getElementById('alUrl').value = '';
  document.getElementById('alDrift').checked = true;
  document.getElementById('alHigh').checked = true;
  const msg = document.getElementById('alMsg');
  msg.className = 'form-msg';
  msg.textContent = 'Defaults restored. Click Save Settings to apply.';
}

async function saveAlertSettings(ev) {
  ev.preventDefault();
  const btn = document.getElementById('btnSaveAlert');
  const msg = document.getElementById('alMsg');
  btn.disabled = true;
  msg.className = 'form-msg';
  const payload = {
    enabled: document.getElementById('alEnabled').checked,
    webhook_type: document.getElementById('alType').value,
    webhook_url: document.getElementById('alUrl').value.trim(),
    alert_on_drift: document.getElementById('alDrift').checked,
    alert_on_high_finding: document.getElementById('alHigh').checked,
  };
  try {
    const res = await apiFetch('/api/alerts/config', {
      method: 'PUT',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    if (res.ok) msg.textContent = 'Alert settings saved.';
    else {
      msg.className = 'form-err';
      msg.textContent = `Error: ${await res.text()}`;
    }
  } catch (err) {
    msg.className = 'form-err';
    msg.textContent = err?.message || 'timeout';
  } finally {
    btn.disabled = false;
  }
}

async function testAlertWebhook() {
  const btn = document.getElementById('btnTestAlert');
  const msg = document.getElementById('alMsg');
  btn.disabled = true;
  msg.className = 'form-msg';
  msg.textContent = 'Sending test webhook...';
  try {
    const res = await apiFetch('/api/alerts/test', { method: 'POST', headers: csrfHeaders() });
    if (res.ok) msg.textContent = 'Test alert delivered.';
    else {
      msg.className = 'form-err';
      msg.textContent = `Failed: ${await res.text()}`;
    }
  } catch (err) {
    msg.className = 'form-err';
    msg.textContent = err?.message || 'timeout';
  } finally {
    btn.disabled = false;
  }
}

// ---- Diff ----
async function runDiff() {
  const a = document.getElementById('diffA').value;
  const b = document.getElementById('diffB').value;
  if (!a || !b) return;
  const out = document.getElementById('diffOut');
  const btn = document.getElementById('btnRunDiff');
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/diff?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
    if (!res.ok) {
      out.innerHTML = `<div class="form-err">${escHtml(await res.text())}</div>`;
      return;
    }
    const d = await res.json();
    const fmtList = (arr, cls, cardCls, sign) =>
      arr
        .slice(0, 20)
        .map(
          (r) => `
      <div class="flow-row flow-card ${cardCls}">
        <div class="mono ${cls}" style="font-size:11px;">${sign} [${escHtml(r.interface)}] ${escHtml(String(r.action).toUpperCase())} ${escHtml(r.src)} → ${escHtml(r.dst)}${r.dst_port ? ':' + escHtml(r.dst_port) : ''}</div>
        <div class="text-muted" style="font-size:11px;">${escHtml(r.description || '-')}</div>
      </div>`,
        )
        .join('') || '<div class="text-muted" style="font-size:11.5px; margin-bottom:8px;">None</div>';

    const modHtml =
      d.modified_rules
        .map(
          (m) => `
      <div class="flow-row flow-card flow-card-mod">
        <div class="mono text-warn" style="font-size:11px;">~ [${escHtml(m.interface)}] ${escHtml(m.description || m.rule_id)}</div>
        <div class="text-muted" style="font-size:11px;">${escHtml(m.changes.join(' | '))}</div>
      </div>`,
        )
        .join('') || '<div class="text-muted" style="font-size:11.5px; margin-bottom:8px;">None</div>';

    out.innerHTML = `
      <div class="mono" style="display:flex; gap:10px; font-size:11.5px; margin-bottom:10px; flex-wrap:wrap;">
        <span class="text-allow">+${d.added_rules.length} added</span>
        <span class="text-block">-${d.removed_rules.length} removed</span>
        <span class="text-warn">~${d.modified_rules.length} modified</span>
        <span class="text-vpn">Aliases +${d.added_aliases.length}/-${d.removed_aliases.length}</span>
      </div>
      <h3 class="insp-sec">Added Rules</h3>${fmtList(d.added_rules, 'text-allow', 'flow-card-add', '+')}
      <h3 class="insp-sec">Removed Rules</h3>${fmtList(d.removed_rules, 'text-block', 'flow-card-remove', '−')}
      <h3 class="insp-sec">Modified Rules</h3>${modHtml}`;
  } catch (err) {
    out.innerHTML = `<div class="form-err">Diff failed: ${escHtml(err?.message || 'timeout')}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ---- Upload XML & Live OPNsense Connect ----
async function handleXmlFile(file) {
  const errEl = document.getElementById('uploadErr');
  const input = document.getElementById('xmlFileInput');
  if (!file) return;
  errEl.textContent = '';
  try {
    const xml = await file.text();
    const client = document.getElementById('uploadClientName')?.value?.trim() || '';
    const jsonPayload = JSON.stringify({ xml, filename: file.name, client_name: client });
    const useJson = new TextEncoder().encode(jsonPayload).length <= 32 * 1024 * 1024;
    const reqInit = useJson
      ? {
          method: 'POST',
          headers: csrfHeaders({ 'Content-Type': 'application/json' }),
          body: jsonPayload,
        }
      : {
          method: 'POST',
          headers: csrfHeaders({
            'Content-Type': 'application/xml',
            'X-Gateview-Filename': file.name.replace(/[^\x20-\xff]/g, '_'),
            'X-Gateview-Client': client.replace(/[^\x20-\xff]/g, '_'),
          }),
          body: xml,
        };
    const res = await apiFetch('/api/upload-xml', reqInit, 30000);
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    BUNDLE = await res.json();
    SIM_INITIALIZED = false;
    closeModal('connectDialog');
    renderAll();
    loadSnapshots();
    showToast(`Uploaded ${file.name}.`, 'ok');
  } catch (err) {
    errEl.textContent = `Upload failed: ${err?.message || 'network timeout'}`;
  } finally {
    if (input) input.value = '';
  }
}

async function connectOpnSense(ev) {
  ev.preventDefault();
  const errEl = document.getElementById('apiErr');
  const btn = document.getElementById('btnConnectSubmit');
  errEl.textContent = '';
  btn.disabled = true;
  const verifyTls = document.getElementById('apiVerifyTls')?.checked ?? true;
  const payload = {
    url: document.getElementById('apiUrl').value.trim(),
    client_name: document.getElementById('apiClientName')?.value?.trim() || '',
    key_file: document.getElementById('apiKeyFile').value.trim() || null,
    api_key: document.getElementById('apiKey').value.trim() || null,
    api_secret: document.getElementById('apiSecret').value.trim() || null,
    insecure_tls: !verifyTls,
  };
  try {
    const res = await apiFetch('/api/connect-opnsense', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    }, 25000);
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    BUNDLE = await res.json();
    SIM_INITIALIZED = false;
    clearConnectCredentials();
    closeModal('connectDialog');
    renderAll();
    loadSnapshots();
    showToast('Live OPNsense snapshot synced.', 'ok');
  } catch (err) {
    errEl.textContent = `Sync failed: ${err?.message || 'timeout'}`;
  } finally {
    btn.disabled = false;
  }
}

// ---- Delegated Global Event Binding ----
function bindEvents() {
  bindDialogs();
  initHoldConfirmDelegation();
  bindTablistKeyboard('#primaryTablist', (tab) => switchTabByName(tab.dataset.tab));
  bindTablistKeyboard('#connectTablist', (tab) => setConnectTab(tab.dataset.connectTab));
  bindTablistKeyboard('#mspSubTabs', (tab) => switchMspView(tab.dataset.mspView));

  // Restore saved rail state cleanly
  let savedRail = false;
  try {
    savedRail = localStorage.getItem('gateview.rail.expanded') === '1';
  } catch (e) {
    savedRail = false;
  }
  setRailExpanded(savedRail, false);

  document.getElementById('btnToggleRail')?.addEventListener('click', () => {
    setRailExpanded(!isRailExpanded(), true);
  });

  document.getElementById('btnMobileMenu')?.addEventListener('click', () => {
    const shell = document.getElementById('appShell');
    const open = shell.classList.toggle('mobile-rail-open');
    document.getElementById('railBackdrop')?.classList.toggle('hidden', !open);
    document.getElementById('btnMobileMenu')?.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  document.getElementById('railBackdrop')?.addEventListener('click', () => closeMobileRail(true));

  document.getElementById('btnThemeToggle')?.addEventListener('click', toggleTheme);
  document.getElementById('btnExportMenu')?.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const menu = document.getElementById('exportMenu');
    const btn = ev.currentTarget;
    const isHidden = menu.classList.contains('hidden');
    closeMenus();
    closePopover();
    if (isHidden) {
      OPEN_MENU_TRIGGER = btn;
      btn.setAttribute('aria-expanded', 'true');
      const rect = btn.getBoundingClientRect();
      positionFloatingEl(menu, rect.right, rect.bottom + 6, true);
      menu.querySelector('[role="menuitem"]')?.focus();
    }
  });

  // Form submissions
  document.getElementById('simForm')?.addEventListener('submit', (ev) => {
    ev.preventDefault();
    runSim();
  });
  document.getElementById('connectApiForm')?.addEventListener('submit', connectOpnSense);
  document.getElementById('acceptRiskForm')?.addEventListener('submit', submitAcceptRisk);
  document.getElementById('addTargetForm')?.addEventListener('submit', submitAddTarget);
  document.getElementById('alertForm')?.addEventListener('submit', saveAlertSettings);

  document.getElementById('btnConfirmXmlDownload')?.addEventListener('click', () => {
    if (PENDING_XML_DOWNLOAD) {
      triggerXmlDownload(PENDING_XML_DOWNLOAD.xml, PENDING_XML_DOWNLOAD.filename);
      PENDING_XML_DOWNLOAD = null;
      showToast('Patched config.xml downloaded.', 'ok');
    }
    closeModal('xmlWarnDialog');
  });

  // Dropzone: click, keyboard, drag & drop
  const dz = document.getElementById('xmlDropzone');
  const fileIn = document.getElementById('xmlFileInput');
  if (dz && fileIn) {
    dz.addEventListener('click', (ev) => {
      if (ev.target !== fileIn) fileIn.click();
    });
    dz.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        fileIn.click();
      }
    });
    ['dragenter', 'dragover'].forEach((evt) => {
      dz.addEventListener(evt, (ev) => {
        ev.preventDefault();
        dz.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach((evt) => {
      dz.addEventListener(evt, (ev) => {
        ev.preventDefault();
        dz.classList.remove('drag-over');
      });
    });
    dz.addEventListener('drop', (ev) => {
      const f = ev.dataTransfer?.files?.[0];
      if (f) handleXmlFile(f);
    });
    fileIn.addEventListener('change', () => handleXmlFile(fileIn.files?.[0]));
  }

  // Inputs & selects
  document.getElementById('hdrSnapSelect')?.addEventListener('change', (ev) => {
    if (ev.target.value) selectSnap(Number(ev.target.value));
  });
  document.getElementById('topoLayoutSelect')?.addEventListener('change', (ev) => setTopoLayout(ev.target.value));
  document.getElementById('matrixCompact')?.addEventListener('change', () => { if (BUNDLE) renderMatrix(BUNDLE.matrix); });
  document.getElementById('complianceProfileSelect')?.addEventListener('change', (ev) => setComplianceProfile(ev.target.value));
  document.getElementById('ruleSearch')?.addEventListener('input', debounce(renderRules, 200));
  document.getElementById('ruleIfaceFilter')?.addEventListener('change', renderRules);
  document.getElementById('showAuto')?.addEventListener('change', renderRules);
  document.getElementById('geoLogSearch')?.addEventListener('input', debounce(() => {
    if (typeof renderGeoLogs === 'function') renderGeoLogs();
  }, 200));

  // Splitter mousedown delegation
  document.addEventListener('mousedown', (ev) => {
    const splitter = ev.target.closest('[data-split-target]');
    if (splitter) startSplitDrag(ev, splitter.getAttribute('data-split-target'));
  });

  // Delegated click handler
  document.addEventListener('click', (ev) => {
    const t = ev.target;

    // Close popovers/menus on outside click
    const pop = document.getElementById('globalPopover');
    if (pop && !pop.classList.contains('hidden') && !pop.contains(t) && !t.closest('.alias-pill') && !t.closest('[data-popout-node]')) {
      closePopover();
    }
    const expM = document.getElementById('exportMenu');
    const rowM = document.getElementById('rowActionMenu');
    if (
      ((expM && !expM.classList.contains('hidden') && !expM.contains(t)) ||
        (rowM && !rowM.classList.contains('hidden') && !rowM.contains(t))) &&
      !t.closest('#btnExportMenu') &&
      !t.closest('[data-rule-menu]') &&
      !t.closest('[data-fleet-menu]')
    ) {
      closeMenus();
    }

    const closePopBtn = t.closest('[data-close-popover]');
    if (closePopBtn) {
      const isNavPopBtn =
        closePopBtn.hasAttribute('data-jump-rule') ||
        closePopBtn.hasAttribute('data-filter-node') ||
        closePopBtn.hasAttribute('data-sim-src');
      closePopover(!isNavPopBtn);
    }
    const closeMenuBtn = t.closest('[data-close-menus]');
    if (closeMenuBtn) closeMenus();

    const closeDlg = t.closest('[data-close-dialog]');
    if (closeDlg) {
      closeModal(closeDlg.getAttribute('data-close-dialog'));
      return;
    }
    const openDlg = t.closest('[data-open-dialog]');
    if (openDlg) {
      openModal(openDlg.getAttribute('data-open-dialog'));
      return;
    }
    const openConn = t.closest('[data-open-connect]');
    if (openConn) {
      setConnectTab(openConn.getAttribute('data-open-connect'));
      openModal('connectDialog');
      return;
    }
    const connTab = t.closest('[data-connect-tab]');
    if (connTab) {
      setConnectTab(connTab.getAttribute('data-connect-tab'));
      return;
    }
    const tabBtn = t.closest('[data-tab]');
    if (tabBtn) {
      switchTabByName(tabBtn.getAttribute('data-tab'));
      return;
    }
    const swTab = t.closest('[data-switch-tab]');
    if (swTab) {
      switchTabByName(swTab.getAttribute('data-switch-tab'));
      return;
    }
    const mspTab = t.closest('[data-msp-view]');
    if (mspTab) {
      switchMspView(mspTab.getAttribute('data-msp-view'));
      return;
    }

    // Hold-confirm buttons should not bubble into clickable cards
    if (t.closest('[data-hold-action]')) return;

    const accBtn = t.closest('[data-accept-rule]');
    if (accBtn) {
      ev.stopPropagation();
      openAcceptRiskModal(
        accBtn.getAttribute('data-accept-rule'),
        accBtn.getAttribute('data-accept-code'),
        accBtn.getAttribute('data-accept-title'),
      );
      return;
    }

    const aliasEl = t.closest('[data-alias-name]');
    if (aliasEl) {
      openAliasPopover(aliasEl.getAttribute('data-alias-name'), ev);
      return;
    }

    const sortBtn = t.closest('[data-sort-col]');
    if (sortBtn) {
      const col = sortBtn.getAttribute('data-sort-col');
      const grp = sortBtn.getAttribute('data-sort-group');
      if (grp === 'rules') {
        if (RULE_SORT.col === col) RULE_SORT.dir *= -1;
        else { RULE_SORT.col = col; RULE_SORT.dir = 1; }
        renderRules();
      } else if (grp === 'snaps') {
        if (SNAP_SORT.col === col) SNAP_SORT.dir *= -1;
        else { SNAP_SORT.col = col; SNAP_SORT.dir = 1; }
        renderSnapshotsTable();
      } else if (grp === 'fleet') {
        if (FLEET_SORT.col === col) FLEET_SORT.dir *= -1;
        else { FLEET_SORT.col = col; FLEET_SORT.dir = 1; }
        renderFleetTable();
      } else if (grp === 'trace') {
        if (TRACE_SORT.col === col) TRACE_SORT.dir *= -1;
        else { TRACE_SORT.col = col; TRACE_SORT.dir = 1; }
        if (LAST_SIM) renderSimResult(LAST_SIM.data, LAST_SIM.payload);
      }
      return;
    }

    const ruleMenuBtn = t.closest('[data-rule-menu]');
    if (ruleMenuBtn) {
      ev.stopPropagation();
      openRuleOverflowMenu(ruleMenuBtn.getAttribute('data-rule-menu'), ruleMenuBtn);
      return;
    }
    const fleetMenuBtn = t.closest('[data-fleet-menu]');
    if (fleetMenuBtn) {
      ev.stopPropagation();
      openFleetOverflowMenu(fleetMenuBtn.getAttribute('data-fleet-menu'), fleetMenuBtn);
      return;
    }

    const wiMove = t.closest('[data-whatif-move]');
    if (wiMove) {
      whatIfMoveRule(wiMove.getAttribute('data-whatif-move'), Number(wiMove.getAttribute('data-move-dir')));
      return;
    }
    const wiDel = t.closest('[data-whatif-delete]');
    if (wiDel) {
      whatIfDeleteRule(wiDel.getAttribute('data-whatif-delete'));
      return;
    }

    const topoAct = t.closest('[data-topo-action]');
    if (topoAct) { setTopoFilter(topoAct.getAttribute('data-topo-action'), topoAct); return; }
    const topoDir = t.closest('[data-topo-dir]');
    if (topoDir) { setTopoDir(topoDir.getAttribute('data-topo-dir'), topoDir); return; }
    const topoZoom = t.closest('[data-topo-zoom]');
    if (topoZoom) { zoomTopo(Number(topoZoom.getAttribute('data-topo-zoom'))); return; }
    const toggleS = t.closest('[data-toggle-side]');
    if (toggleS) { toggleSide(toggleS.getAttribute('data-toggle-side')); return; }

    const matF = t.closest('[data-matrix-filter]');
    if (matF) { setMatrixFilter(matF.getAttribute('data-matrix-filter'), matF); return; }
    const matCell = t.closest('[data-matrix-src]');
    if (matCell) { inspectMatrixCell(matCell.getAttribute('data-matrix-src'), matCell.getAttribute('data-matrix-dst'), matCell); return; }

    const preset = t.closest('[data-sim-preset]');
    if (preset) {
      const p = (window._SIM_PRESETS || [])[Number(preset.getAttribute('data-sim-preset'))];
      if (p) { SIM_INITIALIZED = true; applySimPreset(p); }
      return;
    }
    const simZone = t.closest('[data-sim-src]:not([data-geo-trace])');
    if (simZone) {
      const portRaw = simZone.getAttribute('data-sim-port');
      prefillSimFromZones(simZone.getAttribute('data-sim-src'), simZone.getAttribute('data-sim-dst'), portRaw ? Number(portRaw) : null);
      return;
    }
    const simRule = t.closest('[data-sim-rule]');
    if (simRule) { prefillSimFromRule(simRule.getAttribute('data-sim-rule')); return; }
    const filterNode = t.closest('[data-filter-node]');
    if (filterNode) { filterByNode(filterNode.getAttribute('data-filter-node')); return; }
    const selEdge = t.closest('[data-select-edge]');
    if (selEdge) { selectTopoEdge(selEdge.getAttribute('data-select-edge')); return; }
    const jumpEl = t.closest('[data-jump-rule]');
    if (jumpEl) {
      jumpToRule(jumpEl.getAttribute('data-jump-rule'), jumpEl.getAttribute('data-shadow-id') || '');
      return;
    }

    const selSnap = t.closest('[data-select-snap]');
    if (selSnap) {
      selectSnap(Number(selSnap.getAttribute('data-select-snap')), selSnap.getAttribute('data-goto-topo') === '1');
      return;
    }
    const syncT = t.closest('[data-sync-target]');
    if (syncT) { syncTargetNow(Number(syncT.getAttribute('data-sync-target')), syncT); return; }

    // Geo-IP delegated actions
    const gView = t.closest('[data-geo-view]');
    if (gView) { setGeoView(gView.getAttribute('data-geo-view'), gView); return; }
    const gMode = t.closest('[data-geo-mode]');
    if (gMode) { setGeoMode(gMode.getAttribute('data-geo-mode'), gMode); return; }
    const gSrc = t.closest('[data-geo-src]');
    if (gSrc) { setGeoSourceMode(gSrc.getAttribute('data-geo-src'), gSrc); return; }
    const gZoom = t.closest('[data-geo-zoom]');
    if (gZoom) { zoomGeoView(Number(gZoom.getAttribute('data-geo-zoom'))); return; }
    const gLogF = t.closest('[data-geo-log-filter]');
    if (gLogF) { setGeoLogFilter(gLogF.getAttribute('data-geo-log-filter'), gLogF); return; }
    const gPmode = t.closest('[data-pmode]');
    if (gPmode) { setGeoPushMode(gPmode.getAttribute('data-pmode')); return; }
    const gStage = t.closest('[data-geo-stage-cc]');
    if (gStage) { toggleCountryBlock(gStage.getAttribute('data-geo-stage-cc')); return; }
    const gFilter = t.closest('[data-geo-filter-cc]');
    if (gFilter) { setGeoCountryFilter(gFilter.getAttribute('data-geo-filter-cc')); return; }
    const gTrace = t.closest('[data-geo-trace]');
    if (gTrace) {
      explainLogEvent(
        gTrace.getAttribute('data-iface'),
        gTrace.getAttribute('data-src'),
        gTrace.getAttribute('data-dst'),
        gTrace.getAttribute('data-proto'),
        gTrace.getAttribute('data-port'),
      );
      return;
    }

    // Named actions
    const actEl = t.closest('[data-action]');
    if (actEl) {
      const a = actEl.getAttribute('data-action');
      if (a === 'retry-load') loadCurrent();
      else if (a === 'jump-audit') { switchTabByName('rules'); document.getElementById('rulesTopStrip').classList.remove('hidden'); }
      else if (a === 'open-alias-drawer') openAliasNatDrawer();
      else if (a === 'export-svg') { closeMenus(); if (typeof exportTopoSvg === 'function') exportTopoSvg(); }
      else if (a === 'export-drawio') { closeMenus(); if (typeof exportTopoDrawio === 'function') exportTopoDrawio(); }
      else if (a === 'topo-fit') fitTopoView();
      else if (a === 'topo-reset') clearTopoFocus();
      else if (a === 'toggle-whatif') toggleWhatIfMode();
      else if (a === 'toggle-prune') togglePruneMode();
      else if (a === 'toggle-rules-top') document.getElementById('rulesTopStrip').classList.toggle('hidden');
      else if (a === 'export-xml') exportPatchedXml();
      else if (a === 'reset-whatif') resetWhatIf();
      else if (a === 'copy-prune') copyPruneChecklist();
      else if (a === 'sync-all') syncAllTargets();
      else if (a === 'open-alerts') openAlertModal();
      else if (a === 'reset-alerts') resetAlertDefaults();
      else if (a === 'test-alert') testAlertWebhook();
      else if (a === 'run-diff') runDiff();
      else if (a === 'geo-poll') toggleGeoPoll();
      else if (a === 'geo-spin') toggleGlobeSpin();
      else if (a === 'geo-reset') resetGeoView();
      else if (a === 'geo-push-open') openGeoPushModal(true);
      else if (a === 'geo-undo') undoGeoStage();
      else if (a === 'geo-clear') clearGeoStage();
      else if (a === 'geo-copy-snippet') copyGeoPushSnippet();
      else if (a === 'geo-clear-cc') clearGeoCountryFilter();
      else if (a === 'geo-retry') loadGeoTraffic();
    }
  });

  // Delegated change for What-If checkboxes
  document.addEventListener('change', (ev) => {
    const chk = ev.target.closest('[data-whatif-toggle]');
    if (chk) whatIfToggleRule(chk.getAttribute('data-whatif-toggle'));
  });

  // Arrow-key navigation inside popup menus
  ['#exportMenu', '#rowActionMenu'].forEach((sel) => {
    const m = document.querySelector(sel);
    if (!m) return;
    m.addEventListener('keydown', (ev) => {
      const items = [...m.querySelectorAll('[role="menuitem"]')].filter((x) => !x.disabled);
      if (!items.length) return;
      const idx = items.indexOf(document.activeElement);
      let next = -1;
      if (ev.key === 'ArrowDown') next = (idx + 1) % items.length;
      else if (ev.key === 'ArrowUp') next = (idx - 1 + items.length) % items.length;
      else if (ev.key === 'Home') next = 0;
      else if (ev.key === 'End') next = items.length - 1;
      if (next >= 0) {
        ev.preventDefault();
        items[next].focus();
      }
    });
  });

  // Keyboard activation for clickable cards / trace rows
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      const target = ev.target;
      if (target && target.classList?.contains('clickable-row') && target.hasAttribute('data-jump-rule') && !target.closest('button')) {
        ev.preventDefault();
        jumpToRule(target.getAttribute('data-jump-rule'), target.getAttribute('data-shadow-id') || '');
        return;
      }
    }

    // Alt+\ toggles left navigation rail cleanly
    if (ev.code === 'Backslash' && ev.altKey && !ev.metaKey && !ev.ctrlKey) {
      ev.preventDefault();
      setRailExpanded(!isRailExpanded(), true);
      return;
    }

    if (ev.key === 'Escape') {
      const hasOpenDialog = !!document.querySelector('dialog.app-dialog[open]');
      if (!hasOpenDialog) {
        const pop = document.getElementById('globalPopover');
        const expM = document.getElementById('exportMenu');
        const rowM = document.getElementById('rowActionMenu');
        const shell = document.getElementById('appShell');
        if (pop && !pop.classList.contains('hidden')) {
          closePopover(true);
        } else if ((expM && !expM.classList.contains('hidden')) || (rowM && !rowM.classList.contains('hidden'))) {
          closeMenus(true);
        } else if (shell && shell.classList.contains('mobile-rail-open')) {
          closeMobileRail(true);
        } else if (window.ACTIVE_TAB === 'topo') {
          clearTopoFocus();
        }
      }
      return;
    }

    const tag = (document.activeElement?.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select' || document.querySelector('dialog.app-dialog[open]')) return;

    if (ev.key >= '1' && ev.key <= '6' && !ev.metaKey && !ev.ctrlKey && !ev.altKey) {
      ev.preventDefault();
      switchTabByName(TAB_KEYS[Number(ev.key) - 1]);
      return;
    }
    if (ev.key === '/') {
      ev.preventDefault();
      if (window.ACTIVE_TAB === 'geo') {
        document.getElementById('geoLogSearch')?.focus();
      } else {
        switchTabByName('rules');
        document.getElementById('ruleSearch')?.focus();
      }
    }
  });

  window.addEventListener('resize', () => {
    positionRailIndicator();
    if (window.innerWidth <= 900 && !window._wasMobileView) {
      window._wasMobileView = true;
      document.getElementById('matrixInspector')?.classList.add('collapsed');
      document.getElementById('topoInspector')?.classList.add('collapsed');
      document.getElementById('diffSide')?.classList.add('collapsed');
    } else if (window.innerWidth > 900 && window._wasMobileView) {
      window._wasMobileView = false;
      closeMobileRail();
      document.getElementById('matrixInspector')?.classList.remove('collapsed');
      document.getElementById('topoInspector')?.classList.remove('collapsed');
      document.getElementById('diffSide')?.classList.remove('collapsed');
    }
  });
  window.addEventListener('hashchange', () => {
    const h = location.hash.replace('#', '');
    if (TAB_KEYS.includes(h) && h !== window.ACTIVE_TAB) switchTabByName(h, false);
  });
}

// ---- Boot ----
function boot() {
  bindEvents();
  const initialHash = location.hash.replace('#', '');
  const startTab = TAB_KEYS.includes(initialHash) ? initialHash : 'topo';
  switchTabByName(startTab, false);
  syncThemeButton();
  loadCurrent();
  window._wasMobileView = window.innerWidth <= 900;
  if (window._wasMobileView) {
    document.getElementById('matrixInspector')?.classList.add('collapsed');
    document.getElementById('topoInspector')?.classList.add('collapsed');
    document.getElementById('diffSide')?.classList.add('collapsed');
  }
}

boot();
