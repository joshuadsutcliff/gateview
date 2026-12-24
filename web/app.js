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
let WHATIF_EXTRA_ALIASES = {};
let WHATIF_CONSOLIDATION_NOTE = '';
let WHATIF_DRAFT_SEQ = 0;
let PUSH_AUDIT_LIST = [];
let STAGED_PUSH_RESP = null;
let PUSH_PLAN_SEQ = 0;
let WHATIF_EVAL_SEQ = 0;
let SNAP_SELECT_SEQ = 0;
let UPLOAD_IN_FLIGHT = false;
let PUSH_APPLY_IN_FLIGHT = false;
let ACTIVE_ROLLBACK = null;
let ROLLBACK_TICK_TIMER = null;
let ROLLBACK_PROBE_TIMER = null;
let PRUNE_ONLY = false;
let DECAY_FILTER = 'all';
let EXPOSURE_OPEN = false;
let EXPOSURE_TIER_FILTER = 'all';
let HOST_MAP = new Map();
let PERSISTED_HOST_IPS = new Set();
let ACTIVITY_MAP = new Map();
let SIM_INITIALIZED = false;
let GEO_LOADED_ONCE = false;
let LAST_FOCUS_BY_DIALOG = new WeakMap();
let OPEN_MENU_TRIGGER = null;
let OPEN_POPOVER_TRIGGER = null;
let SESSION_REDIRECTING = false;

const TAB_KEYS = ['topo', 'matrix', 'sim', 'rules', 'msp', 'geo'];
window.ACTIVE_TAB = 'topo';

function isLivePushEnabled() {
  if (BUNDLE && typeof BUNDLE.live_push_enabled === 'boolean') return BUNDLE.live_push_enabled;
  return (document.querySelector('meta[name="gateview-live-push"]')?.getAttribute('content') || '') === 'enabled';
}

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
  const res = await fetch(url, opts);
  if (res.status === 401 && !String(url).includes('/api/auth/login')) {
    if (typeof stopRollbackTimers === 'function') stopRollbackTimers();
    const authMeta = document.querySelector('meta[name="gateview-auth"]')?.getAttribute('content') || '';
    if (WHATIF_ACTIVE) {
      setAppError(
        'Session expired or server restarted (HTTP 401). Sign in from a new tab to keep your in-memory What-If edits, then click Retry.',
        authMeta.includes('token') ? 'signin-newtab' : 'reload',
      );
    } else if (authMeta.includes('token') && window.location.pathname !== '/login') {
      if (!SESSION_REDIRECTING) {
        SESSION_REDIRECTING = true;
        setAppError('Session expired or server restarted. Redirecting to sign in...', 'signin');
        window.location.assign('/login?error=expired');
      }
    } else {
      setAppError(
        'Session expired or reverse-proxy authentication required (HTTP 401). Reload the page to re-authenticate.',
        'reload',
      );
    }
  } else if (res.status === 403) {
    try {
      const peek = await res.clone().text();
      if (peek.includes('X-Gateview-Token')) {
        setAppError(
          WHATIF_ACTIVE
            ? 'Gateview restarted and rotated its session CSRF token. Export or copy your unsaved What-If edits first. Reloading this page will clear in-memory edits.'
            : 'Gateview restarted and rotated its session CSRF token. Reload this page to reconnect.',
          'reload',
        );
      }
    } catch (e) {
      void e;
    }
  }
  return res;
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

function setAppError(msg, mode = 'retry') {
  const bar = document.getElementById('appErrorBanner');
  const txt = document.getElementById('appErrorText');
  const signInBtn = document.getElementById('appErrorSignIn');
  const reloadBtn = document.getElementById('appErrorReload');
  const retryBtn = document.getElementById('appErrorRetry');
  if (!bar || !txt) return;
  if (!msg) {
    bar.classList.add('hidden');
    txt.textContent = '';
    signInBtn?.classList.add('hidden');
    reloadBtn?.classList.add('hidden');
    retryBtn?.classList.remove('hidden');
  } else {
    txt.textContent = msg;
    bar.classList.remove('hidden');
    if (signInBtn) {
      const showSignIn = mode === 'signin' || mode === 'signin-newtab';
      signInBtn.classList.toggle('hidden', !showSignIn);
      if (mode === 'signin-newtab') {
        signInBtn.setAttribute('target', '_blank');
        signInBtn.setAttribute('rel', 'noopener noreferrer');
        signInBtn.textContent = 'Sign In (New Tab)';
      } else {
        signInBtn.removeAttribute('target');
        signInBtn.removeAttribute('rel');
        signInBtn.textContent = 'Sign In';
      }
    }
    reloadBtn?.classList.toggle('hidden', mode !== 'reload');
    retryBtn?.classList.toggle('hidden', mode === 'signin');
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
  if (!dlg.open) {
    const active = document.activeElement;
    if (active && active !== document.body && active.isConnected) {
      LAST_FOCUS_BY_DIALOG.set(dlg, active);
    }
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
    let mouseDownOnBackdrop = false;
    dlg.addEventListener('mousedown', (ev) => {
      mouseDownOnBackdrop = ev.target === dlg;
    });
    dlg.addEventListener('click', (ev) => {
      if (ev.target === dlg && mouseDownOnBackdrop) {
        if (dlg.id === 'stagedPushDialog' && ACTIVE_ROLLBACK && !ACTIVE_ROLLBACK.finished) {
          return;
        }
        if (dlg.querySelector('form')) {
          return;
        }
        dlg.close();
      }
      mouseDownOnBackdrop = false;
    });
    dlg.addEventListener('cancel', (ev) => {
      if (dlg.id === 'stagedPushDialog' && ACTIVE_ROLLBACK && !ACTIVE_ROLLBACK.finished) {
        ev.preventDefault();
        showToast('Confirm or wait for the rollback window before closing.', 'warn', 3000);
      }
    });
    dlg.addEventListener('close', () => {
      if (dlg.id === 'connectDialog') clearConnectCredentials();
      if (dlg.id === 'xmlWarnDialog') PENDING_XML_DOWNLOAD = null;
      if (dlg.id === 'stagedPushDialog') {
        if (ACTIVE_ROLLBACK) ACTIVE_ROLLBACK.finished = true;
        stopRollbackTimers();
      }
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
  else if (act === 'delete-assertion' && id) deleteAssertionNow(id, btn);
  else if (act === 'geo-push-exec') executeGeoIpPush();
  else if (act === 'whatif-push-exec') executeStagedPush();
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

function normalizeHostIp(raw) {
  if (!raw) return '';
  return String(raw).trim().replace(/\/(32|128)$/i, '').toLowerCase();
}

function hostDisplayName(h) {
  if (!h) return '';
  const name = String(h.hostname || '').trim();
  const dom = String(h.domain || '').trim().replace(/^\.+/, '');
  if (!dom || name.includes('.')) return name;
  return `${name}.${dom}`;
}

function rebuildHostIndex() {
  HOST_MAP = new Map();
  const list = BUNDLE?.hosts || [];
  list.forEach((h) => {
    const k = normalizeHostIp(h.ip);
    if (k) {
      HOST_MAP.set(k, Object.assign({}, h, { display: hostDisplayName(h) }));
    }
  });
  PERSISTED_HOST_IPS = new Set((BUNDLE?.persisted_host_ips || []).map(normalizeHostIp));
  const badge = document.getElementById('hostsBtnBadge');
  if (badge) badge.textContent = String(list.length);
  populateHostDatalist();
  syncSimHostHints();
}

function lookupHost(raw) {
  const k = normalizeHostIp(raw);
  if (!k) return null;
  return HOST_MAP.get(k) || null;
}
window.lookupHost = lookupHost;

function ipv4ToInt(ip) {
  const parts = String(ip || '').trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d+$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n < 0 || n > 255) return null;
    val = (val * 256) + n;
  }
  return val >>> 0;
}

function hostsForCidr(cidr) {
  if (!cidr || !String(cidr).includes('/')) return [];
  const [netStr, prefixStr] = String(cidr).split('/');
  const netInt = ipv4ToInt(netStr);
  const prefix = Number(prefixStr);
  if (netInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return [];
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (netInt & mask) >>> 0;
  const out = [];
  for (const h of HOST_MAP.values()) {
    const hi = ipv4ToInt(h.ip);
    if (hi !== null && ((hi & mask) >>> 0) === network) {
      out.push(h);
    }
  }
  return out.sort((a, b) => a.hostname.localeCompare(b.hostname));
}
window.hostsForCidr = hostsForCidr;

function populateHostDatalist() {
  const dl = document.getElementById('hostIpDatalist');
  if (!dl) return;
  const list = [...HOST_MAP.values()].sort((a, b) => a.hostname.localeCompare(b.hostname));
  dl.innerHTML = list
    .map((h) => `<option value="${escHtml(h.ip)}">${escHtml(h.display)} (${escHtml(h.source)})</option>`)
    .join('');
}

function syncSimHostHints() {
  const pairs = [
    ['simSrc', 'simSrcHostHint'],
    ['simDst', 'simDstHostHint'],
  ];
  pairs.forEach(([inId, hintId]) => {
    const inp = document.getElementById(inId);
    const hint = document.getElementById(hintId);
    if (!inp || !hint) return;
    const h = lookupHost(inp.value);
    hint.textContent = h ? `Resolved: ${h.display} (${h.source})` : '';
  });
}

function rebuildActivityIndex() {
  ACTIVITY_MAP = new Map();
  (BUNDLE?.rule_activity || []).forEach((a) => {
    ACTIVITY_MAP.set(a.rule_id, a);
  });
}

function renderEndpointCell(val, negated = false) {
  const pre = negated ? '!' : '';
  const allAliases = Object.assign({}, BUNDLE?.snapshot?.aliases || {}, WHATIF_ACTIVE ? WHATIF_EXTRA_ALIASES : {});
  if (BUNDLE && Object.keys(allAliases).some((k) => k.toLowerCase() === val.toLowerCase())) {
    return `${pre}<button type="button" class="alias-pill" data-alias-name="${escHtml(val)}">${escHtml(val)}</button>`;
  }
  const z = zoneObj(val);
  if (z) return `${pre}<span title="${escHtml(z.cidr || z.device)}">${escHtml(z.name)}</span>`;
  const h = lookupHost(val);
  if (h) {
    return `${pre}<span title="${escHtml(h.display)} (${escHtml(h.source)})">${escHtml(val)}</span><span class="host-badge" title="${escHtml(h.display)}${h.mac ? ' · ' + escHtml(h.mac) : ''}">${escHtml(h.hostname)}</span>`;
  }
  return `${pre}${escHtml(val)}`;
}

function openAliasPopover(name, ev) {
  if (ev) ev.stopPropagation();
  if (!BUNDLE) return;
  const allAliases = Object.assign({}, BUNDLE.snapshot.aliases || {}, WHATIF_ACTIVE ? WHATIF_EXTRA_ALIASES : {});
  const key = Object.keys(allAliases).find((k) => k.toLowerCase() === name.toLowerCase());
  if (!key) return;
  const a = allAliases[key];
  const resolved = WHATIF_EXTRA_ALIASES[key] ? a.values : expandAliasValues(key);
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
  loadCurrent().then(() => {
    if (WHATIF_ACTIVE && WHATIF_RULES) evalWhatIf();
  });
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
    if (res.status === 401) {
      return;
    }
    if (!res.ok) {
      setAppError(`Failed to load active snapshot (HTTP ${res.status}): ${await res.text()}`);
      return;
    }
    setAppError(null);
    BUNDLE = await res.json();
    renderAll();
    loadSnapshots();
    loadFleetTargets();
    loadPushAudit();
    loadGitOpsConfig();
  } catch (err) {
    setAppError(`Unable to load snapshot: ${err?.message || 'network timeout'}`);
  }
}

const PLATFORM_META = {
  opnsense: { label: 'OPNsense', cls: 'plat-opnsense', xmlWrite: true, livePush: true },
  pfsense: { label: 'pfSense', cls: 'plat-pfsense', xmlWrite: true, livePush: false },
  unifi: { label: 'UniFi', cls: 'plat-unifi', xmlWrite: false, livePush: false },
  mikrotik: { label: 'MikroTik', cls: 'plat-mikrotik', xmlWrite: false, livePush: false },
  edgeos: { label: 'EdgeOS / VyOS', cls: 'plat-edgeos', xmlWrite: false, livePush: false },
  proxmox: { label: 'Proxmox VE', cls: 'plat-proxmox', xmlWrite: false, livePush: false },
  nftables: { label: 'nftables / UFW', cls: 'plat-nftables', xmlWrite: false, livePush: false },
  tailscale: { label: 'Tailscale', cls: 'plat-tailscale', xmlWrite: false, livePush: false },
};

function getPlatformMeta(plat) {
  const key = String(plat || '').toLowerCase();
  return PLATFORM_META[key] || { label: (plat || 'UNKNOWN').toUpperCase(), cls: 'plat-generic', xmlWrite: false, livePush: false };
}

function renderAll() {
  window.BUNDLE = BUNDLE;
  rebuildHostIndex();
  rebuildActivityIndex();
  syncThemeButton();
  if (typeof renderGeoSourceState === 'function') renderGeoSourceState();
  if (typeof renderGeoLogs === 'function' && window.GEO_STATE?.data) renderGeoLogs();
  const { snapshot: s, audit: a, matrix: m, graph: g } = BUNDLE;
  const pMeta = getPlatformMeta(s.platform);
  const platPill = document.getElementById('hdrPlatformPill');
  if (platPill) {
    platPill.textContent = pMeta.label;
    platPill.className = `platform-pill ${pMeta.cls}`;
    platPill.title = pMeta.livePush
      ? `${pMeta.label} (XML write-back & live push supported)`
      : pMeta.xmlWrite
        ? `${pMeta.label} (XML write-back supported; live push OPNsense-only)`
        : `${pMeta.label} (read-only analysis & in-memory What-If)`;
  }
  document.getElementById('hdrMeta').textContent = `${s.hostname} · ${pMeta.label} · ${s.source}`;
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
  renderAssertions();
  renderConsolidations();
  renderExposureBoard();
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
  syncSimHostHints();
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
  syncSimHostHints();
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
  syncSimHostHints();
  runSim();
}

async function runSim() {
  const btn = document.getElementById('btnRunSim');
  const out = document.getElementById('simOutput');
  const portVal = document.getElementById('simPort').value.trim();
  let dstPort = null;
  if (portVal) {
    if (!/^\d+$/.test(portVal)) {
      out.innerHTML = '<div class="form-err" role="alert">Destination port must be a number between 1 and 65535.</div>';
      return;
    }
    const parsedPort = Number(portVal);
    if (parsedPort < 1 || parsedPort > 65535) {
      out.innerHTML = '<div class="form-err" role="alert">Destination port must be between 1 and 65535.</div>';
      return;
    }
    dstPort = parsedPort;
  }
  const proto = document.getElementById('simProto').value;
  if (proto === 'icmp' && dstPort !== null) {
    out.innerHTML = '<div class="form-err" role="alert">Destination port must be empty when protocol is ICMP.</div>';
    return;
  }
  const payload = {
    ingress_interface: document.getElementById('simIface').value,
    src_ip: document.getElementById('simSrc').value.trim(),
    dst_ip: document.getElementById('simDst').value.trim(),
    protocol: proto,
    dst_port: dstPort,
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

  const srcHost = lookupHost(payload.src_ip);
  const dstHost = lookupHost(payload.dst_ip);
  const natHost = hitNat ? lookupHost(d.nat_match.rewritten_dst) : null;
  const stages = [
    { lbl: zoneShort(payload.ingress_interface), sub: srcHost ? `${srcHost.hostname} (${payload.src_ip})` : payload.src_ip, active: true, color: tok.cobalt },
    { lbl: 'NAT / RDR', sub: hitNat ? `→ ${natHost ? natHost.hostname : d.nat_match.rewritten_dst}` : 'No rewrite', active: hitNat, color: tok.vpn },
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

  const canSaveAssertion = d.decision === 'pass' || d.decision === 'block' || d.decision === 'reject';
  const saveAsrtBtn = canSaveAssertion
    ? '<button type="button" class="btn btn-sm btn-primary" id="btnSaveSimAssertion" data-action="save-sim-assertion">Save as Assertion</button>'
    : '<button type="button" class="btn btn-sm" id="btnSaveSimAssertion" disabled title="Only Pass or Block/Reject decisions can be saved as assertions">Save as Assertion</button>';

  const flowHostSub = [
    `${payload.src_ip}${srcHost ? ` (${srcHost.display})` : ''}`,
    `→ ${payload.dst_ip}${dstHost ? ` (${dstHost.display})` : ''}${payload.dst_port ? `:${payload.dst_port}` : ''}`,
    hitNat ? ` [NAT → ${d.nat_match.rewritten_dst}${natHost ? ` (${natHost.display})` : ''}]` : '',
  ].join(' ');

  out.innerHTML = `
    <div class="verdict ${isPass ? 'pass' : 'block'}">
      <div><div class="text-muted" style="font-size:10.5px; text-transform:uppercase; letter-spacing:0.06em;">Packet Decision</div><div class="mono" style="font-size:20px; font-weight:600;">${escHtml(d.decision.toUpperCase())}</div><div class="mono text-muted" style="font-size:11px; margin-top:2px;">${escHtml(flowHostSub)}</div></div>
      <div class="verdict-actions">
        <div style="text-align:right; font-size:12.5px;">${escHtml(d.matched_description)}</div>
        ${saveAsrtBtn}
      </div>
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

// ---- Policy Assertions (Intent Tests) ----
function activeAssertionReport() {
  if (WHATIF_ACTIVE && WHATIF_DELTA && WHATIF_DELTA.assertions_after) {
    return WHATIF_DELTA.assertions_after;
  }
  return BUNDLE?.assertion_report || { total: 0, passed: 0, failed: 0, skipped: 0, results: [] };
}

function toggleAssertionsPanel(forceShow = null) {
  const panel = document.getElementById('assertionsPanel');
  const btn = document.getElementById('btnToggleAssertions');
  if (!panel) return;
  const shouldHide = forceShow === true ? false : forceShow === false ? true : !panel.classList.contains('hidden');
  panel.classList.toggle('hidden', shouldHide);
  if (btn) btn.setAttribute('aria-expanded', shouldHide ? 'false' : 'true');
}

function renderAssertions() {
  const summaryEl = document.getElementById('assertionsSummaryStrip');
  const listEl = document.getElementById('assertionsList');
  const badgeEl = document.getElementById('assertionsBtnBadge');
  if (!summaryEl || !listEl) return;

  const items = BUNDLE?.assertions || [];
  const report = activeAssertionReport();
  const regressions = WHATIF_ACTIVE && WHATIF_DELTA ? WHATIF_DELTA.assertion_regressions || [] : [];
  const fixes = WHATIF_ACTIVE && WHATIF_DELTA ? WHATIF_DELTA.assertion_fixes || [] : [];
  const regMap = new Map(regressions.map((r) => [r.assertion_id, r]));
  const fixMap = new Map(fixes.map((f) => [f.assertion_id, f]));
  const resMap = new Map((report.results || []).map((r) => [r.assertion_id, r]));

  if (badgeEl) {
    badgeEl.textContent =
      report.failed > 0
        ? `${report.passed}/${report.total} · ${report.failed} FAIL`
        : `${report.passed}/${report.total}`;
    badgeEl.className = `badge ${
      regressions.length > 0 || report.failed > 0
        ? 'b-block'
        : report.total > 0 && report.passed > 0
          ? 'b-pass'
          : 'b-info'
    }`;
  }

  const regBadge =
    regressions.length > 0
      ? `<span class="badge b-regression">${regressions.length} REGRESSION${regressions.length === 1 ? '' : 'S'}</span>`
      : '';
  const fixBadge =
    fixes.length > 0
      ? `<span class="badge b-fixed">+${fixes.length} FIXED</span>`
      : '';
  summaryEl.innerHTML = `
    <span class="badge b-pass">PASS ${report.passed}</span>
    <span class="badge ${report.failed > 0 ? 'b-block' : 'b-skipped'}">FAIL ${report.failed}</span>
    <span class="badge b-skipped">SKIP ${report.skipped}</span>
    ${regBadge}
    ${fixBadge}
  `;

  if (!items.length) {
    listEl.innerHTML =
      '<div class="text-muted" style="font-size:11.5px; padding:4px 0;">No policy assertions saved yet. Add one here, import a JSON suite, or lock in a trace from Packet Tester.</div>';
    return;
  }

  listEl.innerHTML = items
    .map((a) => {
      const out = resMap.get(a.id);
      const status = out ? out.status : a.enabled ? 'fail' : 'skipped';
      const isReg = regMap.has(a.id);
      const isFix = fixMap.has(a.id);
      const statusCls =
        status === 'pass' ? 'b-pass' : status === 'fail' ? 'b-block' : 'b-skipped';
      const rowCls = `assertion-row assertion-${escHtml(status)}${isReg ? ' assertion-regressed' : ''}`;
      const portSuffix = a.dst_port != null ? `:${escHtml(a.dst_port)}` : '';
      const actualTxt = out?.actual_action ? String(out.actual_action).toUpperCase() : '—';
      const ruleLink = out?.matched_rule_id
        ? `<button type="button" class="btn btn-sm btn-ghost" data-jump-rule="${escHtml(out.matched_rule_id)}" title="Jump to matching rule">Rule →</button>`
        : '';
      const deltaBadge = isReg
        ? '<span class="badge b-regression">REGRESSED (PASS → FAIL)</span>'
        : isFix
          ? '<span class="badge b-fixed">FIXED (FAIL → PASS)</span>'
          : '';
      return `<div class="${rowCls}" id="assertion-row-${escHtml(a.id)}" tabindex="-1">
        <div style="display:flex; align-items:center; gap:8px; flex:1; min-width:0;">
          <input type="checkbox" ${a.enabled ? 'checked' : ''} data-assertion-toggle="${escHtml(a.id)}" aria-label="Enable assertion ${escHtml(a.name)}" />
          <div class="assertion-main">
            <div class="assertion-title-line">
              <span class="badge ${statusCls}">${escHtml(String(status).toUpperCase())}</span>
              ${deltaBadge}
              <strong style="font-weight:600;">${escHtml(a.name)}</strong>
              ${a.notes ? `<span class="text-muted" style="font-size:11px;">· ${escHtml(a.notes)}</span>` : ''}
            </div>
            <div class="assertion-spec-line">
              <span>[${escHtml(zoneShort(a.src_zone))}] ${escHtml(a.src_ip)} → ${escHtml(a.dst_ip)} (${escHtml(String(a.protocol).toUpperCase())}${portSuffix})</span>
              <span>Expected: <strong class="${a.expected_action === 'pass' ? 'text-allow' : 'text-block'}">${escHtml(String(a.expected_action).toUpperCase())}</strong></span>
              <span>Actual: <strong>${escHtml(actualTxt)}</strong></span>
            </div>
            <div class="assertion-trace-line">
              <span>${escHtml(out?.trace_summary || '')}</span>
              ${ruleLink}
            </div>
          </div>
        </div>
        <span class="row-actions">
          <button type="button" class="btn btn-sm" data-assertion-edit="${escHtml(a.id)}">Edit</button>
          <button type="button" class="btn btn-sm btn-danger btn-hold" data-hold-action="delete-assertion" data-hold-id="${escHtml(a.id)}" title="Hold 0.7s to delete assertion"><span>Delete</span></button>
        </span>
      </div>`;
    })
    .join('');
}

function populateAssertionZoneSelect(selectedZone = '') {
  const sel = document.getElementById('asrtZone');
  if (!sel) return;
  const ifaces = BUNDLE?.snapshot?.interfaces?.length
    ? BUNDLE.snapshot.interfaces
    : [{ id: 'wan', name: 'WAN' }, { id: 'lan', name: 'LAN' }];
  const opts = ifaces.map(
    (i) => `<option value="${escHtml(i.id)}">${escHtml(zoneFriendly(i.id, true))}</option>`,
  );
  if (
    selectedZone &&
    !ifaces.some(
      (i) =>
        i.id.toLowerCase() === selectedZone.toLowerCase() ||
        i.name.toLowerCase() === selectedZone.toLowerCase(),
    )
  ) {
    opts.push(`<option value="${escHtml(selectedZone)}">${escHtml(selectedZone)} (custom)</option>`);
  }
  sel.innerHTML = opts.join('');
  if (selectedZone) {
    const match = ifaces.find(
      (i) =>
        i.id.toLowerCase() === selectedZone.toLowerCase() ||
        i.name.toLowerCase() === selectedZone.toLowerCase(),
    );
    sel.value = match ? match.id : selectedZone;
  }
}

function syncAssertionPortState() {
  const proto = document.getElementById('asrtProto')?.value || 'tcp';
  const portEl = document.getElementById('asrtPort');
  if (!portEl) return;
  if (proto === 'icmp') {
    portEl.value = '';
    portEl.disabled = true;
    portEl.placeholder = 'N/A for ICMP';
  } else {
    portEl.disabled = false;
    portEl.placeholder = '443 (optional)';
  }
}

function openAssertionModal(editId = null) {
  const titleEl = document.getElementById('assertionDialogTitle');
  const errEl = document.getElementById('asrtErr');
  errEl.textContent = '';

  if (editId) {
    const a = (BUNDLE?.assertions || []).find((x) => x.id === editId);
    if (!a) return;
    titleEl.textContent = 'Edit Policy Assertion';
    document.getElementById('asrtId').value = a.id;
    document.getElementById('asrtName').value = a.name;
    populateAssertionZoneSelect(a.src_zone);
    document.getElementById('asrtSrcIp').value = a.src_ip;
    document.getElementById('asrtDstIp').value = a.dst_ip;
    document.getElementById('asrtProto').value = a.protocol;
    document.getElementById('asrtPort').value = a.dst_port != null ? String(a.dst_port) : '';
    document.getElementById('asrtExpected').value = a.expected_action;
    document.getElementById('asrtNotes').value = a.notes || '';
    document.getElementById('asrtEnabled').checked = !!a.enabled;
  } else {
    titleEl.textContent = 'New Policy Assertion';
    document.getElementById('asrtId').value = '';
    document.getElementById('asrtName').value = '';
    const firstIface = BUNDLE?.snapshot?.interfaces?.[0]?.id || 'lan';
    populateAssertionZoneSelect(firstIface);
    document.getElementById('asrtSrcIp').value = sampleIpForZone(firstIface);
    document.getElementById('asrtDstIp').value = '1.1.1.1';
    document.getElementById('asrtProto').value = 'tcp';
    document.getElementById('asrtPort').value = '443';
    document.getElementById('asrtExpected').value = 'pass';
    document.getElementById('asrtNotes').value = '';
    document.getElementById('asrtEnabled').checked = true;
  }
  syncAssertionPortState();
  openModal('assertionDialog');
}

async function refreshAssertionsState() {
  const res = await apiFetch('/api/assertions');
  if (!res.ok) throw new Error(await res.text());
  const data = await res.json();
  if (BUNDLE) {
    BUNDLE.assertions = data.assertions || [];
    BUNDLE.assertion_report = data.report;
  }
  if (WHATIF_ACTIVE && WHATIF_RULES) {
    await evalWhatIf();
  } else {
    renderAssertions();
  }
}

async function submitAssertionForm(ev) {
  ev.preventDefault();
  const errEl = document.getElementById('asrtErr');
  const btn = document.getElementById('btnAssertionSubmit');
  errEl.textContent = '';

  const editId = document.getElementById('asrtId').value.trim();
  const name = document.getElementById('asrtName').value.trim();
  const src_zone = document.getElementById('asrtZone').value.trim();
  const src_ip = document.getElementById('asrtSrcIp').value.trim();
  const dst_ip = document.getElementById('asrtDstIp').value.trim();
  const protocol = document.getElementById('asrtProto').value;
  const portRaw = document.getElementById('asrtPort').value.trim();
  const expected_action = document.getElementById('asrtExpected').value;
  const notes = document.getElementById('asrtNotes').value.trim();
  const enabled = document.getElementById('asrtEnabled').checked;

  let dst_port = null;
  if (portRaw && protocol !== 'icmp') {
    if (!/^\d+$/.test(portRaw) || Number(portRaw) < 1 || Number(portRaw) > 65535) {
      errEl.textContent = 'Destination port must be between 1 and 65535.';
      return;
    }
    dst_port = Number(portRaw);
  }

  btn.disabled = true;
  try {
    const payload = { name, src_zone, src_ip, dst_ip, protocol, dst_port, expected_action, enabled, notes };
    const url = editId ? `/api/assertions/${encodeURIComponent(editId)}` : '/api/assertions';
    const method = editId ? 'PUT' : 'POST';
    const res = await apiFetch(url, {
      method,
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    closeModal('assertionDialog');
    try {
      await refreshAssertionsState();
    } catch (refreshErr) {
      showToast(`Assertion saved, but refreshing list failed: ${refreshErr?.message || 'error'}`, 'warn', 5000);
    }
    showToast(editId ? 'Policy assertion updated.' : 'Policy assertion added.', 'ok');
  } catch (err) {
    errEl.textContent = err?.message || 'Request failed';
  } finally {
    btn.disabled = false;
  }
}

async function toggleAssertionEnabled(id, enabled) {
  const a = (BUNDLE?.assertions || []).find((x) => x.id === id);
  if (!a) return;
  try {
    const res = await apiFetch(`/api/assertions/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        name: a.name,
        src_zone: a.src_zone,
        src_ip: a.src_ip,
        dst_ip: a.dst_ip,
        protocol: a.protocol,
        dst_port: a.dst_port,
        expected_action: a.expected_action,
        enabled,
        notes: a.notes || '',
      }),
    });
    if (!res.ok) {
      showToast(`Toggle failed: ${await res.text()}`, 'error');
      renderAssertions();
      return;
    }
    await refreshAssertionsState();
  } catch (err) {
    showToast(`Toggle error: ${err?.message || 'timeout'}`, 'error');
    renderAssertions();
  }
}

async function deleteAssertionNow(id, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/assertions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: csrfHeaders(),
    });
    if (!res.ok) {
      showToast(`Delete assertion failed: ${await res.text()}`, 'error');
      return;
    }
    await refreshAssertionsState();
    showToast('Policy assertion deleted.', 'ok');
  } catch (err) {
    showToast(`Delete error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runAllAssertionsNow() {
  const btn = document.getElementById('btnRunAssertions');
  if (btn) btn.disabled = true;
  try {
    if (WHATIF_ACTIVE && WHATIF_RULES) {
      await evalWhatIf();
      const report = activeAssertionReport();
      showToast(
        `Evaluated ${report.total} assertions (What-If): ${report.passed} pass, ${report.failed} fail, ${report.skipped} skip.`,
        report.failed > 0 ? 'warn' : 'ok',
      );
      return;
    }
    const res = await apiFetch('/api/assertions/run', {
      method: 'POST',
      headers: csrfHeaders(),
    });
    if (!res.ok) {
      showToast(`Assertion run failed: ${await res.text()}`, 'error');
      return;
    }
    const report = await res.json();
    if (BUNDLE) BUNDLE.assertion_report = report;
    renderAssertions();
    showToast(
      `Evaluated ${report.total} assertions: ${report.passed} pass, ${report.failed} fail, ${report.skipped} skip.`,
      report.failed > 0 ? 'warn' : 'ok',
    );
  } catch (err) {
    showToast(`Assertion run error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function exportAssertionsSuite() {
  const items = BUNDLE?.assertions || [];
  const json = JSON.stringify({ schema: 'gateview.assertions.v1', assertions: items }, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  const host = (BUNDLE?.snapshot?.hostname || 'gateview').replace(/[^a-zA-Z0-9_-]/g, '-');
  a.download = `${host}-assertions.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast(`Exported ${items.length} policy assertion(s).`, 'ok');
}

function openAssertionImportModal() {
  document.getElementById('asrtImportErr').textContent = '';
  document.getElementById('asrtImportJson').value = '';
  const fileEl = document.getElementById('asrtImportFile');
  if (fileEl) fileEl.value = '';
  openModal('assertionImportDialog');
}

async function submitAssertionImport(ev) {
  ev.preventDefault();
  const errEl = document.getElementById('asrtImportErr');
  const btn = document.getElementById('btnAssertionImportSubmit');
  const raw = document.getElementById('asrtImportJson').value.trim();
  const mode = document.getElementById('asrtImportMode').value;
  errEl.textContent = '';
  if (!raw) {
    errEl.textContent = 'Select a JSON file or paste an assertion suite.';
    return;
  }
  btn.disabled = true;
  try {
    const res = await apiFetch('/api/assertions/import', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ mode, suite: raw }),
    });
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    const data = await res.json();
    if (BUNDLE) {
      BUNDLE.assertions = data.assertions || [];
      BUNDLE.assertion_report = data.report;
    }
    closeModal('assertionImportDialog');
    if (WHATIF_ACTIVE && WHATIF_RULES) await evalWhatIf();
    else renderAssertions();
    showToast(`Imported ${data.imported} policy assertion(s) (${data.mode}).`, 'ok');
  } catch (err) {
    errEl.textContent = err?.message || 'Import failed';
  } finally {
    btn.disabled = false;
  }
}

async function saveLastSimAsAssertion() {
  if (!LAST_SIM || !LAST_SIM.data || !LAST_SIM.payload) return;
  const { data: d, payload: p } = LAST_SIM;
  if (d.decision !== 'pass' && d.decision !== 'block' && d.decision !== 'reject') {
    showToast('Only Pass or Block/Reject traces can be saved as assertions.', 'warn');
    return;
  }
  const btn = document.getElementById('btnSaveSimAssertion');
  if (btn) btn.disabled = true;
  const expected = d.decision === 'pass' ? 'pass' : 'block';
  const portPart = p.dst_port != null ? `:${p.dst_port}` : '';
  const name = `${zoneShort(p.ingress_interface)} ${p.src_ip} → ${p.dst_ip} ${String(p.protocol).toUpperCase()}${portPart} (${expected.toUpperCase()})`.slice(0, 200);
  const notes = `Locked from Packet Tester (${d.matched_description || 'simulated'})`.slice(0, 1000);
  try {
    const res = await apiFetch('/api/assertions', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        name,
        src_zone: p.ingress_interface,
        src_ip: p.src_ip,
        dst_ip: p.dst_ip,
        protocol: p.protocol,
        dst_port: p.dst_port,
        expected_action: expected,
        enabled: true,
        notes,
      }),
    });
    if (!res.ok) {
      showToast(`Save assertion failed: ${await res.text()}`, 'error');
      if (btn) btn.disabled = false;
      return;
    }
    await refreshAssertionsState();
    if (btn) btn.textContent = 'Saved ✓';
    showToast(`Saved policy assertion: ${name}`, 'ok');
  } catch (err) {
    showToast(`Save assertion error: ${err?.message || 'timeout'}`, 'error');
    if (btn) btn.disabled = false;
  }
}

function focusAssertionRow(id) {
  toggleAssertionsPanel(true);
  const row = document.getElementById(`assertion-row-${id}`);
  if (row) {
    const reduced = window.reducedMotionMql ? window.reducedMotionMql.matches : false;
    row.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' });
    row.focus({ preventScroll: true });
  }
}

// ---- What-If & Safe-to-Prune ----
function clearWhatIfState() {
  WHATIF_ACTIVE = false;
  WHATIF_RULES = null;
  WHATIF_DELTA = null;
  WHATIF_EXTRA_ALIASES = {};
  WHATIF_CONSOLIDATION_NOTE = '';
  document.getElementById('btnWhatIf')?.classList.remove('btn-primary');
  document.getElementById('whatIfBanner')?.classList.add('hidden');
}

function toggleWhatIfMode() {
  if (!BUNDLE) return;
  WHATIF_ACTIVE = !WHATIF_ACTIVE;
  const btn = document.getElementById('btnWhatIf');
  const ban = document.getElementById('whatIfBanner');
  if (WHATIF_ACTIVE) {
    WHATIF_RULES = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
    WHATIF_DELTA = null;
    WHATIF_EXTRA_ALIASES = {};
    WHATIF_CONSOLIDATION_NOTE = '';
    btn.classList.add('btn-primary');
    ban.classList.remove('hidden');
    renderWhatIfBanner();
  } else {
    clearWhatIfState();
  }
  renderAssertions();
  renderRules();
}

function resetWhatIf() {
  if (!WHATIF_ACTIVE) return;
  WHATIF_RULES = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
  WHATIF_DELTA = null;
  WHATIF_EXTRA_ALIASES = {};
  WHATIF_CONSOLIDATION_NOTE = '';
  renderWhatIfBanner();
  renderAssertions();
  renderRules();
}

async function previewConsolidationInWhatIf(candidateId) {
  if (!BUNDLE) return;
  const cand = (BUNDLE.consolidations || []).find((c) => c.id === candidateId);
  if (!cand) return;

  if (!WHATIF_ACTIVE) {
    WHATIF_ACTIVE = true;
    WHATIF_RULES = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
    document.getElementById('btnWhatIf')?.classList.add('btn-primary');
    document.getElementById('whatIfBanner')?.classList.remove('hidden');
  }
  // Start cleanly from current snapshot rules when applying a consolidation preview
  const working = JSON.parse(JSON.stringify(BUNDLE.snapshot.rules));
  const mergeSet = new Set(cand.rule_ids);
  const anchorId = cand.rule_ids[0];
  const nextRules = [];
  let inserted = false;
  for (const r of working) {
    if (r.id === anchorId && !inserted) {
      nextRules.push(JSON.parse(JSON.stringify(cand.merged_rule)));
      inserted = true;
    } else if (!mergeSet.has(r.id)) {
      nextRules.push(r);
    }
  }
  nextRules.forEach((r, idx) => { r.order = idx + 1; });

  WHATIF_RULES = nextRules;
  WHATIF_EXTRA_ALIASES = {};
  WHATIF_EXTRA_ALIASES[cand.proposed_alias.name] = cand.proposed_alias;
  WHATIF_CONSOLIDATION_NOTE = `Consolidation preview: ${cand.rule_ids.length} rules → 1 rule using proposed alias ${cand.proposed_alias.name} (${cand.proposed_alias.values.join(', ')}).`;

  await evalWhatIf();
  showToast(`Previewing consolidation (${cand.proposed_alias.name}) in What-If.`, 'ok', 3200);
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

function whatIfRuleDiffState(rule) {
  if (!WHATIF_ACTIVE || !BUNDLE?.snapshot?.rules) return 'unchanged';
  const orig = BUNDLE.snapshot.rules.find((x) => x.id === rule.id);
  if (!orig) return 'new';
  const changed =
    orig.enabled !== rule.enabled ||
    orig.action !== rule.action ||
    orig.floating !== rule.floating ||
    orig.quick !== rule.quick ||
    orig.direction !== rule.direction ||
    String(orig.interface).toLowerCase() !== String(rule.interface).toLowerCase() ||
    orig.ip_family !== rule.ip_family ||
    String(orig.protocol).toLowerCase() !== String(rule.protocol).toLowerCase() ||
    orig.src !== rule.src ||
    Boolean(orig.src_not) !== Boolean(rule.src_not) ||
    (orig.src_port || '') !== (rule.src_port || '') ||
    orig.dst !== rule.dst ||
    Boolean(orig.dst_not) !== Boolean(rule.dst_not) ||
    (orig.dst_port || '') !== (rule.dst_port || '') ||
    (orig.gateway || '') !== (rule.gateway || '') ||
    Boolean(orig.log) !== Boolean(rule.log) ||
    (orig.description || '') !== (rule.description || '');
  return changed ? 'edited' : 'unchanged';
}

function populateRuleEditorChoices(editingRule = null) {
  const ifSel = document.getElementById('reInterface');
  const epList = document.getElementById('reEndpointDatalist');
  const portList = document.getElementById('rePortDatalist');
  const posSel = document.getElementById('rePosition');
  const ifaces = BUNDLE?.snapshot?.interfaces || [];
  const aliases = Object.values(BUNDLE?.snapshot?.aliases || {});

  if (ifSel) {
    const opts = [
      '<option value="floating">Floating (all interfaces)</option>',
      ...ifaces.map(
        (i) =>
          `<option value="${escHtml(i.id)}">${escHtml(i.name)} (${escHtml(i.id)}${i.cidr ? ' · ' + escHtml(i.cidr) : ''})</option>`,
      ),
    ];
    if (
      editingRule &&
      editingRule.interface &&
      editingRule.interface !== 'floating' &&
      !ifaces.some((i) => i.id.toLowerCase() === editingRule.interface.toLowerCase())
    ) {
      opts.push(
        `<option value="${escHtml(editingRule.interface)}">${escHtml(editingRule.interface)}</option>`,
      );
    }
    ifSel.innerHTML = opts.join('');
  }

  if (epList) {
    const tokens = new Set(['any', '(self)']);
    ifaces.forEach((i) => {
      tokens.add(i.id);
      tokens.add(`${i.id}ip`);
      if (i.cidr) tokens.add(i.cidr);
    });
    aliases.filter((a) => a.alias_type !== 'port').forEach((a) => tokens.add(a.name));
    (BUNDLE?.hosts || []).slice(0, 40).forEach((h) => tokens.add(h.ip));
    epList.innerHTML = [...tokens].map((t) => `<option value="${escHtml(t)}"></option>`).join('');
  }

  if (portList) {
    const ports = new Set(['22', '53', '80', '443', '3389', '8080', '8443', '51820']);
    aliases.filter((a) => a.alias_type === 'port').forEach((a) => ports.add(a.name));
    portList.innerHTML = [...ports].map((p) => `<option value="${escHtml(p)}"></option>`).join('');
  }

  if (posSel && !editingRule) {
    const rules = (WHATIF_RULES || []).filter((r) => !r.automatic);
    const posOpts = [
      '<option value="top">Top (#1 — evaluated first)</option>',
      '<option value="bottom">Bottom (end of rule table)</option>',
      ...rules.slice(0, 40).map(
        (r) =>
          `<option value="before:${escHtml(r.id)}">Before #${escHtml(r.order)} (${escHtml(zoneShort(r.interface))}: ${escHtml((r.description || r.action).slice(0, 34))})</option>`,
      ),
    ];
    posSel.innerHTML = posOpts.join('');
  }

  // Dynamically preserve any uncommon action or protocol on existing rules so editing never rewrites them
  if (editingRule) {
    const actSel = document.getElementById('reAction');
    if (actSel && editingRule.action && ![...actSel.options].some((o) => o.value === editingRule.action)) {
      const opt = document.createElement('option');
      opt.value = editingRule.action;
      opt.textContent = editingRule.action.toUpperCase();
      actSel.appendChild(opt);
    }
    const protoSel = document.getElementById('reProtocol');
    const normProto = (editingRule.protocol || 'any').toLowerCase();
    if (protoSel && ![...protoSel.options].some((o) => o.value === normProto)) {
      const opt = document.createElement('option');
      opt.value = normProto;
      opt.textContent = normProto.toUpperCase();
      protoSel.appendChild(opt);
    }
  }
}

function syncRuleEditorFloatingState() {
  const flt = document.getElementById('reFloating')?.checked;
  const quickEl = document.getElementById('reQuick');
  if (quickEl && !flt) {
    quickEl.checked = true;
  }
}

function openRuleEditorModal(ruleId = null) {
  if (!BUNDLE) return;
  if (!WHATIF_ACTIVE) toggleWhatIfMode();
  const existing = ruleId ? (WHATIF_RULES || []).find((r) => r.id === ruleId) : null;
  populateRuleEditorChoices(existing);

  document.getElementById('ruleEditorTitle').textContent = existing
    ? `Edit Firewall Rule #${existing.order}`
    : 'New Firewall Rule';
  document.getElementById('reRuleId').value = existing ? existing.id : '';
  document.getElementById('rePositionRow')?.classList.toggle('hidden', !!existing);
  document.getElementById('reErr').textContent = '';

  const defaultIface = BUNDLE?.snapshot?.interfaces?.find((i) => i.id === 'lan')?.id
    || BUNDLE?.snapshot?.interfaces?.[0]?.id
    || 'lan';

  document.getElementById('reAction').value = existing ? existing.action : 'pass';
  document.getElementById('reDirection').value = existing ? existing.direction : 'in';
  document.getElementById('reInterface').value = existing ? existing.interface : defaultIface;
  document.getElementById('reIpFamily').value = existing ? existing.ip_family : 'inet';
  document.getElementById('reProtocol').value = existing ? (existing.protocol || 'any').toLowerCase() : 'tcp';
  document.getElementById('reEnabled').checked = existing ? !!existing.enabled : true;
  document.getElementById('reFloating').checked = existing ? !!existing.floating : false;
  document.getElementById('reQuick').checked = existing ? !!existing.quick : true;
  document.getElementById('reLog').checked = existing ? !!existing.log : true;
  document.getElementById('reSrc').value = existing ? existing.src : defaultIface;
  document.getElementById('reSrcNot').checked = existing ? !!existing.src_not : false;
  document.getElementById('reSrcPort').value = existing?.src_port || '';
  document.getElementById('reDst').value = existing ? existing.dst : 'any';
  document.getElementById('reDstNot').checked = existing ? !!existing.dst_not : false;
  document.getElementById('reDstPort').value = existing?.dst_port || '';
  document.getElementById('reGateway').value = existing?.gateway || '';
  document.getElementById('reDescr').value = existing ? existing.description : '';
  document.getElementById('btnRuleEditorSubmit').textContent = existing
    ? 'Update Rule in Sandbox'
    : 'Add Rule to Sandbox';

  openModal('ruleEditorDialog');
}

async function submitRuleEditorForm(ev) {
  ev.preventDefault();
  if (!WHATIF_RULES) return;
  const errEl = document.getElementById('reErr');
  errEl.textContent = '';

  const editId = document.getElementById('reRuleId').value.trim();
  const action = document.getElementById('reAction').value;
  const direction = document.getElementById('reDirection').value;
  const ifaceRaw = document.getElementById('reInterface').value.trim();
  const ipFamily = document.getElementById('reIpFamily').value;
  const protocol = document.getElementById('reProtocol').value.trim().toLowerCase() || 'any';
  const enabled = document.getElementById('reEnabled').checked;
  const floating = document.getElementById('reFloating').checked || ifaceRaw === 'floating';
  const quick = floating ? document.getElementById('reQuick').checked : true;
  const log = document.getElementById('reLog').checked;
  const src = document.getElementById('reSrc').value.trim() || 'any';
  const srcNot = document.getElementById('reSrcNot').checked;
  const srcPortRaw = document.getElementById('reSrcPort').value.trim();
  const dst = document.getElementById('reDst').value.trim() || 'any';
  const dstNot = document.getElementById('reDstNot').checked;
  const dstPortRaw = document.getElementById('reDstPort').value.trim();
  const gwRaw = document.getElementById('reGateway').value.trim();
  const descr = document.getElementById('reDescr').value.trim();

  if (!ifaceRaw) {
    errEl.textContent = 'Select an interface or Floating.';
    return;
  }
  if ((srcPortRaw || dstPortRaw) && !['tcp', 'udp', 'tcp/udp', 'any'].includes(protocol)) {
    errEl.textContent = `Ports are only valid for TCP, UDP, TCP/UDP, or Any (selected: ${protocol}).`;
    return;
  }

  const srcPort = srcPortRaw && srcPortRaw.toLowerCase() !== 'any' ? srcPortRaw : null;
  const dstPort = dstPortRaw && dstPortRaw.toLowerCase() !== 'any' ? dstPortRaw : null;
  const gateway = gwRaw || null;

  if (editId) {
    const target = WHATIF_RULES.find((r) => r.id === editId);
    if (!target) {
      errEl.textContent = 'Rule no longer exists in sandbox.';
      return;
    }
    target.action = action;
    target.direction = direction;
    target.interface = ifaceRaw;
    target.ip_family = ipFamily;
    target.protocol = protocol;
    target.enabled = enabled;
    target.floating = floating;
    target.quick = quick;
    target.log = log;
    target.src = src;
    target.src_not = srcNot;
    target.src_port = srcPort;
    target.dst = dst;
    target.dst_not = dstNot;
    target.dst_port = dstPort;
    target.gateway = gateway;
    target.description = descr;
    closeModal('ruleEditorDialog');
    await evalWhatIf();
    showToast(`Updated rule #${target.order} in What-If Sandbox.`, 'ok', 2600);
  } else {
    WHATIF_DRAFT_SEQ += 1;
    const newRule = {
      id: `draft-rule-${WHATIF_DRAFT_SEQ}`,
      order: 1,
      enabled,
      floating,
      automatic: false,
      quick,
      action,
      interface: ifaceRaw,
      direction,
      ip_family: ipFamily,
      protocol,
      src,
      src_not: srcNot,
      src_port: srcPort,
      dst,
      dst_not: dstNot,
      dst_port: dstPort,
      gateway,
      log,
      description: descr || `${action.toUpperCase()} ${src} -> ${dst}`,
      stats: null,
    };
    const pos = document.getElementById('rePosition')?.value || 'top';
    if (pos === 'top') {
      WHATIF_RULES.unshift(newRule);
    } else if (pos === 'bottom') {
      WHATIF_RULES.push(newRule);
    } else if (pos.startsWith('before:')) {
      const refId = pos.slice(7);
      const idx = WHATIF_RULES.findIndex((r) => r.id === refId);
      if (idx >= 0) WHATIF_RULES.splice(idx, 0, newRule);
      else WHATIF_RULES.push(newRule);
    } else {
      WHATIF_RULES.unshift(newRule);
    }
    WHATIF_RULES.forEach((r, i) => { r.order = i + 1; });
    closeModal('ruleEditorDialog');
    await evalWhatIf();
    showToast(`Added new ${action.toUpperCase()} rule at #${newRule.order} in What-If Sandbox.`, 'ok', 2800);
  }
}

// ---- Staged OPNsense Push & 60s Dead-Man's-Switch Rollback ----
function stopRollbackTimers() {
  if (ROLLBACK_TICK_TIMER) {
    clearInterval(ROLLBACK_TICK_TIMER);
    ROLLBACK_TICK_TIMER = null;
  }
  if (ROLLBACK_PROBE_TIMER) {
    clearInterval(ROLLBACK_PROBE_TIMER);
    ROLLBACK_PROBE_TIMER = null;
  }
}

function closeStagedPushModal() {
  if (ACTIVE_ROLLBACK) ACTIVE_ROLLBACK.finished = true;
  stopRollbackTimers();
  closeModal('stagedPushDialog');
}

function setStagedPushStep(step) {
  const isCountdown = step === 'countdown';
  document.getElementById('pushStepReview')?.classList.toggle('hidden', isCountdown);
  document.getElementById('pushStepCountdown')?.classList.toggle('hidden', !isCountdown);
  const badge = document.getElementById('stagedPushStepBadge');
  if (badge) {
    badge.textContent = isCountdown
      ? 'Step 2 · 60s Dead-Man\'s-Switch'
      : 'Step 1 · Dry-Run Review';
  }
}

async function openStagedPushModal() {
  if (!WHATIF_ACTIVE || !WHATIF_RULES) return;
  stopRollbackTimers();
  ACTIVE_ROLLBACK = null;
  STAGED_PUSH_RESP = null;
  setStagedPushStep('review');
  document.getElementById('pushReviewErr').textContent = '';
  const ovAck = document.getElementById('pushOverrideAck');
  if (ovAck) ovAck.checked = false;

  // Populate target selector from fleet targets
  const sel = document.getElementById('pushTargetSelect');
  if (sel) {
    if (FLEET_TARGETS.length > 0) {
      sel.disabled = false;
      sel.innerHTML = FLEET_TARGETS.map(
        (t) =>
          `<option value="${escHtml(t.id)}">${escHtml(t.client_name)}${t.site_name ? ' · ' + escHtml(t.site_name) : ''} (${escHtml(t.url)})</option>`,
      ).join('');
    } else {
      sel.disabled = true;
      sel.innerHTML = '<option value="">No OPNsense fleet target configured (Dry-Run preview only)</option>';
    }
  }

  const expBtn = document.getElementById('pushExportXmlFallbackBtn');
  if (expBtn) {
    expBtn.classList.toggle('hidden', !(BUNDLE && BUNDLE.has_raw_xml));
  }

  openModal('stagedPushDialog');
  await refreshStagedPushPlan();
}

function updatePushLiveButtonLock() {
  const btn = document.getElementById('btnPushLiveExec');
  if (!btn) return;
  const resp = STAGED_PUSH_RESP;
  const liveEnabled = resp ? !!resp.live_push_enabled : isLivePushEnabled();
  if (!liveEnabled) {
    btn.disabled = true;
    btn.title = 'Live OPNsense push is experimental and disabled by default. Restart Gateview with GATEVIEW_ENABLE_LIVE_PUSH=1 to opt in.';
    const span = btn.querySelector('span');
    if (span) span.textContent = 'Live Push Disabled (Opt-In)';
    return;
  }
  if (!resp || !resp.target_configured || !(resp.plan?.operations || []).length) {
    btn.disabled = true;
    btn.title = !resp?.target_configured
      ? 'Configure an OPNsense fleet target in Fleet & Snaps first'
      : 'No pushable OPNsense MVC operations staged';
    const span = btn.querySelector('span');
    if (span) {
      span.textContent = !resp?.target_configured
        ? 'No OPNsense Target'
        : 'No Live Ops to Push';
    }
    return;
  }
  const blocked = !!resp.plan?.safety_gate?.blocked_by_safety_gate;
  const acked = !!document.getElementById('pushOverrideAck')?.checked;
  if (blocked && !acked) {
    btn.disabled = true;
    btn.title = 'Blocked by Pre-Flight Safety Gate';
    const span = btn.querySelector('span');
    if (span) span.textContent = 'Locked by Safety Gate';
  } else {
    btn.disabled = false;
    btn.title = 'Experimental: press and hold to push staged rules to OPNsense';
    const span = btn.querySelector('span');
    if (span) span.textContent = blocked ? 'Hold to Override & Push (Exp.)' : 'Hold to Push Live (Experimental)';
  }
}

async function refreshStagedPushPlan() {
  if (!WHATIF_RULES) return;
  const reqSeq = ++PUSH_PLAN_SEQ;
  const errEl = document.getElementById('pushReviewErr');
  errEl.textContent = '';
  const liveBtn = document.getElementById('btnPushLiveExec');
  if (liveBtn) liveBtn.disabled = true;
  const selVal = document.getElementById('pushTargetSelect')?.value;
  const targetId = selVal ? Number(selVal) : null;

  try {
    const res = await apiFetch('/api/whatif/push-plan', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        rules: WHATIF_RULES,
        target_id: targetId,
        record_audit: false,
      }),
    });
    if (reqSeq !== PUSH_PLAN_SEQ) return;
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    STAGED_PUSH_RESP = await res.json();
    renderStagedPushReview(STAGED_PUSH_RESP);
  } catch (err) {
    if (reqSeq !== PUSH_PLAN_SEQ) return;
    errEl.textContent = `Push plan failed: ${err?.message || 'timeout'}`;
  }
}

function renderStagedPushReview(resp) {
  const plan = resp.plan;
  const ops = plan.operations || [];
  const legacy = plan.unsupported_legacy_rules || [];
  const sg = plan.safety_gate || {};

  const disabledBox = document.getElementById('pushLiveDisabledBox');
  if (disabledBox) {
    disabledBox.classList.toggle('hidden', !!resp.live_push_enabled);
  }

  // Target hint
  const hintEl = document.getElementById('pushTargetHint');
  if (hintEl) {
    if (!resp.target_configured) {
      hintEl.textContent = 'Configure an OPNsense target in Fleet & Snaps to push live. Dry-run preview and copyable API snippet are ready below.';
    } else if (resp.target_mismatch_warning) {
      hintEl.textContent = `Warning: ${resp.target_mismatch_warning}`;
    } else {
      hintEl.textContent = `Target: ${resp.target_url} · ${resp.rollback_window_secs}s OPNsense rollback window on apply.`;
    }
  }

  // Ops summary chips
  const counts = { add_rule: 0, update_rule: 0, toggle_rule: 0, delete_rule: 0 };
  ops.forEach((o) => { if (counts[o.op] != null) counts[o.op] += 1; });
  const sumEl = document.getElementById('pushOpsSummary');
  if (sumEl) {
    sumEl.innerHTML = `
      <span class="badge b-pass">+${counts.add_rule} Add</span>
      <span class="badge b-info">~${counts.update_rule} Update</span>
      <span class="badge b-medium">⇄${counts.toggle_rule} Toggle</span>
      <span class="badge b-block">-${counts.delete_rule} Delete</span>
      ${legacy.length ? `<span class="badge b-medium">⚠ ${legacy.length} Legacy Skipped</span>` : ''}
      <span class="mono text-muted" style="margin-left:auto;">Score: ${escHtml(plan.score_before)} → ${escHtml(plan.score_after)}</span>
    `;
  }

  // Safety Gate checklist
  const regs = sg.assertion_regressions || [];
  const lockouts = sg.anti_lockout_warnings || [];
  const critExps = sg.new_critical_exposures || [];
  const sgEl = document.getElementById('pushSafetyChecklist');
  if (sgEl) {
    const asrtCls = regs.length > 0 ? 'push-safety-fail' : 'push-safety-pass';
    const lockCls = lockouts.length > 0 ? 'push-safety-fail' : 'push-safety-pass';
    const expCls = critExps.length > 0 ? 'push-safety-warn' : 'push-safety-pass';
    sgEl.innerHTML = `
      <div class="push-safety-item ${asrtCls}">
        <div class="push-safety-hdr"><span>Policy Assertions</span><span class="badge ${regs.length > 0 ? 'b-block' : 'b-pass'}">${regs.length > 0 ? `${regs.length} FAIL` : 'PASS'}</span></div>
        ${regs.length > 0
          ? `<ul class="push-safety-list">${regs.map((r) => `<li><strong>PASS → FAIL:</strong> ${escHtml(r.name)}</li>`).join('')}</ul>`
          : `<div class="text-muted">${plan.assertions_after.total > 0 ? `${plan.assertions_after.passed}/${plan.assertions_after.total} enabled assertions passing.` : 'No regressions detected.'}</div>`}
      </div>
      <div class="push-safety-item ${lockCls}">
        <div class="push-safety-hdr"><span>Anti-Lockout Gate</span><span class="badge ${lockouts.length > 0 ? 'b-block' : 'b-pass'}">${lockouts.length > 0 ? `${lockouts.length} WARN` : 'PASS'}</span></div>
        ${lockouts.length > 0
          ? `<ul class="push-safety-list">${lockouts.map((w) => `<li>${escHtml(w)}</li>`).join('')}</ul>`
          : '<div class="text-muted">LAN / management access rules remain active.</div>'}
      </div>
      <div class="push-safety-item ${expCls}">
        <div class="push-safety-hdr"><span>External Exposure</span><span class="badge ${critExps.length > 0 ? 'b-medium' : 'b-pass'}">${critExps.length > 0 ? `+${critExps.length} HIGH/CRIT` : 'CLEAN'}</span></div>
        ${critExps.length > 0
          ? `<ul class="push-safety-list">${critExps.map((e) => `<li><strong>${escHtml(String(e.risk_tier).toUpperCase())}:</strong> ${escHtml(e.interface)}:${escHtml(e.external_port)} → ${escHtml(e.target)}</li>`).join('')}</ul>`
          : '<div class="text-muted">No new Critical or High WAN exposures introduced.</div>'}
      </div>
    `;
  }

  // Unsupported legacy rule warnings
  const legEl = document.getElementById('pushLegacyBox');
  if (legEl) {
    if (legacy.length > 0 || (plan.warnings || []).length > 0) {
      legEl.classList.remove('hidden');
      const items = [
        ...legacy.map(
          (u) => `<li><strong>${escHtml(u.attempted_action.toUpperCase())} ${escHtml(u.rule_id)}:</strong> ${escHtml(u.reason)}</li>`,
        ),
        ...(plan.warnings || []).map((w) => `<li>${escHtml(w)}</li>`),
      ];
      legEl.innerHTML = `<div style="font-weight:600; margin-bottom:4px;">Compatibility &amp; Legacy Warnings</div><ul class="push-safety-list">${items.join('')}</ul>`;
    } else {
      legEl.classList.add('hidden');
      legEl.innerHTML = '';
    }
  }

  // Operations diff list
  const diffEl = document.getElementById('pushDiffList');
  if (diffEl) {
    if (ops.length === 0) {
      diffEl.innerHTML = '<div class="text-muted" style="font-size:11.5px; padding:4px;">No actionable OPNsense MVC operations staged.</div>';
    } else {
      diffEl.innerHTML = ops
        .map((o) => {
          const bCls =
            o.op === 'add_rule'
              ? 'b-pass'
              : o.op === 'delete_rule'
                ? 'b-block'
                : o.op === 'toggle_rule'
                  ? 'b-medium'
                  : 'b-info';
          const lbl = o.op.replace('_rule', '').toUpperCase();
          return `<div class="push-diff-item"><span class="badge ${bCls}">${escHtml(lbl)}</span><span class="mono">${escHtml(o.summary)}</span></div>`;
        })
        .join('');
    }
  }

  // Override gate checkbox
  const ovBox = document.getElementById('pushOverrideBox');
  const ovAck = document.getElementById('pushOverrideAck');
  if (ovBox && ovAck) {
    ovBox.classList.toggle('hidden', !sg.blocked_by_safety_gate);
    if (!sg.blocked_by_safety_gate) ovAck.checked = false;
  }

  // Copyable OPNsense API preview
  const pre = document.getElementById('pushApiSnippet');
  if (pre) pre.textContent = plan.opnsense_api_preview || '';

  updatePushLiveButtonLock();
}

function copyStagedPushSnippet() {
  const txt = document.getElementById('pushApiSnippet')?.textContent || '';
  if (!txt) return;
  navigator.clipboard?.writeText(txt).then(
    () => showToast('OPNsense API preview snippet copied.', 'ok', 2200),
    () => showToast('Could not copy to clipboard.', 'error'),
  );
}

async function executeStagedPush() {
  if (!WHATIF_RULES || !STAGED_PUSH_RESP) return;
  const errEl = document.getElementById('pushReviewErr');
  errEl.textContent = '';
  const btn = document.getElementById('btnPushLiveExec');
  if (btn) btn.disabled = true;

  const selVal = document.getElementById('pushTargetSelect')?.value;
  const targetId = selVal ? Number(selVal) : STAGED_PUSH_RESP.target_id;
  const forceOverride = !!document.getElementById('pushOverrideAck')?.checked;

  const applySeq = ++PUSH_PLAN_SEQ;
  PUSH_APPLY_IN_FLIGHT = true;
  const execBtn = document.getElementById('btnPushLiveExec');
  if (execBtn) execBtn.disabled = true;

  try {
    const res = await apiFetch(
      '/api/whatif/push-apply',
      {
        method: 'POST',
        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          rules: WHATIF_RULES,
          target_id: targetId,
          force_override: forceOverride,
        }),
      },
      25000,
    );
    PUSH_APPLY_IN_FLIGHT = false;
    if (!res.ok) {
      const rawErr = await res.text();
      let displayErr = rawErr;
      try {
        const parsed = JSON.parse(rawErr);
        if (parsed.error) {
          displayErr = `${parsed.error}${parsed.apply_called === false ? ' (OPNsense /apply was NOT called.)' : ''}${parsed.reverted_via_savepoint ? ' Reverted cleanly via savepoint.' : ''}`;
        }
      } catch (e) {
        void e;
      }
      errEl.textContent = displayErr;
      loadPushAudit();
      updatePushLiveButtonLock();
      return;
    }
    const data = await res.json();
    loadPushAudit();
    const dlg = document.getElementById('stagedPushDialog');
    if (applySeq !== PUSH_PLAN_SEQ || !dlg || !dlg.open) {
      showToast('Push completed after modal closed; check Push History immediately.', 'warn', 6000);
      return;
    }
    enterRollbackCountdown(data);
  } catch (err) {
    PUSH_APPLY_IN_FLIGHT = false;
    errEl.textContent = `Push outcome UNKNOWN (${err?.message || 'timeout/abort'}). The firewall may or may not have applied staged changes. Inspect Push History and firewall before retrying.`;
    loadPushAudit();
    if (execBtn) execBtn.disabled = true;
  }
}

function enterRollbackCountdown(applyResp) {
  setStagedPushStep('countdown');
  const card = document.getElementById('pushCountdownCard');
  const numEl = document.getElementById('pushCountdownNum');
  const fillEl = document.getElementById('pushCountdownFill');
  const subEl = document.getElementById('pushCountdownSubtitle');
  const revEl = document.getElementById('pushRollbackRevBadge');
  const outEl = document.getElementById('pushFinalOutcome');
  const errEl = document.getElementById('pushCountdownErr');
  const confirmBtn = document.getElementById('btnPushConfirm');
  const probeBtn = document.getElementById('btnPushProbeNow');

  card?.classList.remove('state-confirmed', 'state-expired');
  if (outEl) {
    outEl.classList.add('hidden');
    outEl.innerHTML = '';
  }
  if (errEl) errEl.textContent = '';

  const opsEl = document.getElementById('pushAppliedOpsList');
  if (opsEl) {
    opsEl.innerHTML = (applyResp.completed_ops || [])
      .map(
        (o) =>
          `<div class="push-diff-item"><span class="badge b-pass">${escHtml(o.result)}</span><span class="mono">${escHtml(o.summary)}</span></div>`,
      )
      .join('');
  }

  if (!applyResp.rollback_supported || !applyResp.rollback_revision) {
    card?.classList.add('state-confirmed');
    if (numEl) numEl.textContent = 'LIVE';
    if (fillEl) fillEl.style.width = '100%';
    if (subEl) subEl.textContent = 'Target applied changes directly (no server-side rollback revision returned).';
    if (revEl) revEl.textContent = 'Direct Apply';
    if (confirmBtn) confirmBtn.disabled = true;
    if (probeBtn) probeBtn.disabled = false;
    setHeartbeatUi('ok', `Applied ${applyResp.completed_ops.length} op(s) on ${applyResp.target_url}`);
    return;
  }

  const totalSecs = Math.max(1, Number(applyResp.rollback_window_secs || 60));
  const deadlineMs = Date.now() + totalSecs * 1000;
  ACTIVE_ROLLBACK = {
    auditId: applyResp.audit_id,
    targetId: applyResp.target_id,
    targetUrl: applyResp.target_url,
    revision: applyResp.rollback_revision,
    totalSecs,
    deadlineMs,
    finished: false,
  };

  if (revEl) revEl.textContent = `Rev: ${applyResp.rollback_revision}`;
  if (confirmBtn) confirmBtn.disabled = false;
  if (probeBtn) probeBtn.disabled = false;
  setHeartbeatUi('pending', `Probing ${applyResp.target_url}...`);

  const tick = () => {
    if (!ACTIVE_ROLLBACK || ACTIVE_ROLLBACK.finished) return;
    const remMs = Math.max(0, ACTIVE_ROLLBACK.deadlineMs - Date.now());
    const remSecs = Math.ceil(remMs / 1000);
    if (numEl) numEl.textContent = `${remSecs}s`;
    if (fillEl) fillEl.style.width = `${Math.round((remMs / (totalSecs * 1000)) * 100)}%`;
    if (remMs <= 0) {
      markRollbackExpiredUi();
    }
  };

  tick();
  stopRollbackTimers();
  ROLLBACK_TICK_TIMER = setInterval(tick, 250);
  probeStagedPushNow();
  ROLLBACK_PROBE_TIMER = setInterval(probeStagedPushNow, 4000);
}

function setHeartbeatUi(state, text) {
  const dot = document.getElementById('pushHeartbeatDot');
  const txt = document.getElementById('pushHeartbeatText');
  if (dot) {
    dot.classList.remove('heartbeat-ok', 'heartbeat-fail', 'heartbeat-pending');
    dot.classList.add(
      state === 'ok' ? 'heartbeat-ok' : state === 'fail' ? 'heartbeat-fail' : 'heartbeat-pending',
    );
  }
  if (txt) txt.textContent = text;
}

function markRollbackExpiredUi() {
  stopRollbackTimers();
  if (ACTIVE_ROLLBACK) ACTIVE_ROLLBACK.finished = true;
  const card = document.getElementById('pushCountdownCard');
  card?.classList.remove('state-confirmed');
  card?.classList.add('state-expired');
  const numEl = document.getElementById('pushCountdownNum');
  const fillEl = document.getElementById('pushCountdownFill');
  const subEl = document.getElementById('pushCountdownSubtitle');
  const outEl = document.getElementById('pushFinalOutcome');
  const confirmBtn = document.getElementById('btnPushConfirm');
  if (numEl) numEl.textContent = '0s';
  if (fillEl) fillEl.style.width = '0%';
  if (subEl) subEl.textContent = 'Confirmation window expired without confirmation. Remote rollback was not independently verified; re-sync the firewall to confirm state.';
  if (confirmBtn) confirmBtn.disabled = true;
  if (outEl) {
    outEl.classList.remove('hidden');
    outEl.innerHTML = '<div class="push-override-box"><strong>Expired (Unverified):</strong> The confirmation window expired without confirmation. Remote rollback was not independently verified. Re-sync the firewall to confirm state.</div>';
  }
  setHeartbeatUi('fail', 'Window expired (unverified) — re-sync firewall');
  // Trigger one server-side probe so SQLite audit row transitions immediately if not yet ticked
  if (ACTIVE_ROLLBACK) {
    apiFetch('/api/whatif/push-probe', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        target_id: ACTIVE_ROLLBACK.targetId,
        rollback_revision: ACTIVE_ROLLBACK.revision,
      }),
    })
      .then(() => loadPushAudit())
      .catch(() => {});
  }
}

async function probeStagedPushNow() {
  if (!ACTIVE_ROLLBACK) return;
  try {
    const res = await apiFetch(
      '/api/whatif/push-probe',
      {
        method: 'POST',
        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          target_id: ACTIVE_ROLLBACK.targetId,
          rollback_revision: ACTIVE_ROLLBACK.revision,
        }),
      },
      6000,
    );
    if (!res.ok) {
      setHeartbeatUi('fail', `Probe failed (HTTP ${res.status}) — verify firewall connectivity`);
      return;
    }
    const data = await res.json();
    if (data.state === 'outcome_unknown') {
      stopRollbackTimers();
      if (ACTIVE_ROLLBACK) ACTIVE_ROLLBACK.finished = true;
      const confirmBtn = document.getElementById('btnPushConfirm');
      if (confirmBtn) confirmBtn.disabled = true;
      setHeartbeatUi('fail', 'Outcome unknown — re-sync firewall to confirm state');
      return;
    }
    if (data.expired || data.state === 'expired_unverified' || data.state === 'rolled_back') {
      markRollbackExpiredUi();
      return;
    }
    if (data.reachable) {
      setHeartbeatUi('ok', `Target reachable (${data.latency_ms} ms) — safe to confirm`);
    } else {
      setHeartbeatUi('fail', `Target unreachable (${data.detail}) — OPNsense will auto-revert in ${data.remaining_secs}s`);
    }
  } catch (err) {
    setHeartbeatUi('fail', `Probe error: ${err?.message || 'timeout'}`);
  }
}

async function confirmStagedPushNow() {
  if (!ACTIVE_ROLLBACK || ACTIVE_ROLLBACK.finished) return;
  const errEl = document.getElementById('pushCountdownErr');
  const confirmBtn = document.getElementById('btnPushConfirm');
  errEl.textContent = '';
  if (confirmBtn) confirmBtn.disabled = true;

  try {
    const res = await apiFetch(
      '/api/whatif/push-confirm',
      {
        method: 'POST',
        headers: csrfHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          target_id: ACTIVE_ROLLBACK.targetId,
          rollback_revision: ACTIVE_ROLLBACK.revision,
          audit_id: ACTIVE_ROLLBACK.auditId,
        }),
      },
      10000,
    );
    if (!res.ok) {
      const msg = await res.text();
      errEl.textContent = msg;
      if (res.status === 409) {
        markRollbackExpiredUi();
      } else if (confirmBtn) {
        confirmBtn.disabled = false;
      }
      loadPushAudit();
      return;
    }
    const data = await res.json();
    stopRollbackTimers();
    ACTIVE_ROLLBACK.finished = true;
    const card = document.getElementById('pushCountdownCard');
    card?.classList.remove('state-expired');
    card?.classList.add('state-confirmed');
    const numEl = document.getElementById('pushCountdownNum');
    const fillEl = document.getElementById('pushCountdownFill');
    const subEl = document.getElementById('pushCountdownSubtitle');
    const outEl = document.getElementById('pushFinalOutcome');
    if (numEl) numEl.textContent = 'KEPT';
    if (fillEl) fillEl.style.width = '100%';
    if (subEl) subEl.textContent = 'Connectivity verified and OPNsense rollback timer cancelled.';
    setHeartbeatUi('ok', `Confirmed (${data.probe?.latency_ms ?? 0} ms) — changes committed`);
    if (outEl) {
      outEl.classList.remove('hidden');
      outEl.innerHTML = `<div class="push-safety-item push-safety-pass"><strong>Changes Committed:</strong> ${escHtml(data.detail)}</div>`;
    }
    showToast('OPNsense rollback cancelled; changes are now permanent.', 'ok', 3600);
    loadPushAudit();
  } catch (err) {
    errEl.textContent = `Confirm failed: ${err?.message || 'timeout'}`;
    if (confirmBtn) confirmBtn.disabled = false;
  }
}

async function loadPushAudit() {
  try {
    const res = await apiFetch('/api/push-audit');
    if (!res.ok) return;
    PUSH_AUDIT_LIST = await res.json();
    renderPushAuditTable();
  } catch (e) {
    void e;
  }
}

function renderPushAuditTable() {
  const tbody = document.getElementById('pushAuditTbody');
  if (!tbody) return;
  if (!PUSH_AUDIT_LIST.length) {
    tbody.innerHTML =
      '<tr><td colspan="7" class="text-muted" style="text-align:center; padding:16px;">No local OPNsense push events recorded yet. Stage a push from the What-If Sandbox.</td></tr>';
    return;
  }
  tbody.innerHTML = PUSH_AUDIT_LIST.map((e) => {
    const modeCls =
      e.mode === 'confirmed'
        ? 'b-pass'
        : e.mode === 'applied' || e.mode === 'pending' || e.mode === 'expired_unverified' || e.mode === 'outcome_unknown'
          ? 'b-medium'
          : e.mode === 'dry_run'
            ? 'b-info'
            : 'b-block';
    let opsTxt = '-';
    try {
      const o = JSON.parse(e.ops_summary_json || '{}');
      opsTxt = `+${o.add || 0} ~${o.update || 0} ⇄${o.toggle || 0} -${o.delete || 0}${o.unsupported_legacy ? ` (⚠${o.unsupported_legacy} legacy)` : ''}`;
    } catch (err) {
      void err;
    }
    const ts = (e.timestamp || '').slice(0, 19).replace('T', ' ');
    return `<tr>
      <td data-label="Time" class="mono">${escHtml(ts)}</td>
      <td data-label="Target" class="mono text-cobalt">${escHtml(e.target_url)}</td>
      <td data-label="Status"><span class="badge ${modeCls}">${escHtml(e.mode)}</span></td>
      <td data-label="Operations" class="mono">${escHtml(opsTxt)}</td>
      <td data-label="Assertions" class="mono">${escHtml(e.assertion_summary || '-')}</td>
      <td data-label="Rollback Rev" class="mono">${escHtml(e.rollback_revision || '-')}</td>
      <td data-label="Detail" class="col-desc">${escHtml(e.detail || '-')}</td>
    </tr>`;
  }).join('');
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
  const seq = ++WHATIF_EVAL_SEQ;
  try {
    const res = await apiFetch('/api/whatif', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({
        profile: COMPLIANCE_PROFILE,
        rules: WHATIF_RULES,
        extra_aliases: WHATIF_EXTRA_ALIASES,
      }),
    });
    if (seq !== WHATIF_EVAL_SEQ || !WHATIF_ACTIVE) return;
    if (res.ok) {
      WHATIF_DELTA = await res.json();
      if ((WHATIF_DELTA.assertion_regressions || []).length > 0) {
        toggleAssertionsPanel(true);
      }
    } else {
      WHATIF_DELTA = null;
      showToast(`What-If error: ${await res.text()}`, 'error');
    }
  } catch (err) {
    if (seq !== WHATIF_EVAL_SEQ || !WHATIF_ACTIVE) return;
    WHATIF_DELTA = null;
    showToast(`What-If timeout: ${err?.message || 'error'}`, 'error');
  }
  renderWhatIfBanner();
  renderAssertions();
  renderRules();
}

function renderWhatIfBanner() {
  const ban = document.getElementById('whatIfBanner');
  if (!ban) return;
  const hasExtraAlias = Object.keys(WHATIF_EXTRA_ALIASES || {}).length > 0;
  const pMeta = getPlatformMeta(BUNDLE?.snapshot?.platform);
  const readOnlyBadge = !pMeta.livePush
    ? `<span class="badge b-readonly" title="${escHtml(pMeta.label)} snapshots support in-memory What-If scoring, assertions, and matrix simulation; live push targets OPNsense only">${escHtml(pMeta.xmlWrite ? 'XML Export Only' : `Read-Only (${pMeta.label})`)}</span>`
    : '';
  const newRuleBtn = '<button type="button" class="btn btn-sm btn-primary" id="btnWhatIfNewRule" data-action="whatif-new-rule">+ New Rule</button>';
  const stagePushBtn = !pMeta.livePush
    ? `<button type="button" class="btn btn-sm" id="btnWhatIfStagePush" disabled title="${escHtml(pMeta.label)} is read-only for live push; OPNsense MVC live push only targets OPNsense">Push Live (OPNsense only)</button>`
    : hasExtraAlias
      ? '<button type="button" class="btn btn-sm" id="btnWhatIfStagePush" disabled title="Consolidation preview references a proposed GV_* alias; create the alias on OPNsense before staging a live push">Stage Push (alias required)</button>'
      : '<button type="button" class="btn btn-sm" id="btnWhatIfStagePush" data-action="whatif-stage-push" title="Dry-run review always available; live OPNsense apply is Experimental (requires GATEVIEW_ENABLE_LIVE_PUSH=1)">Stage OPNsense Push <span class="badge b-medium" style="margin-left:4px; font-size:9.5px;">Experimental</span></button>';
  const exportBtn = !pMeta.xmlWrite
    ? `<button type="button" class="btn btn-sm" id="btnWhatIfExportXml" disabled title="${escHtml(pMeta.label)} snapshots are read-only for XML write-back; only OPNsense/pfSense config.xml supports patched XML export">Export Patched XML (read-only)</button>`
    : BUNDLE && BUNDLE.has_raw_xml && !hasExtraAlias
      ? '<button type="button" class="btn btn-sm" id="btnWhatIfExportXml" data-action="export-xml">Export Patched XML</button>'
      : hasExtraAlias
        ? '<button type="button" class="btn btn-sm" id="btnWhatIfExportXml" disabled title="Consolidation preview adds a proposed alias; create the alias on OPNsense/pfSense before applying">Export XML (alias required)</button>'
        : '<button type="button" class="btn btn-sm" id="btnWhatIfExportXml" disabled title="Upload a config.xml backup to enable XML export">Export XML (no raw XML)</button>';
  const consNoteHtml = WHATIF_CONSOLIDATION_NOTE
    ? `<div class="mono text-accent" style="font-size:11px;">${escHtml(WHATIF_CONSOLIDATION_NOTE)}</div>`
    : '';
  if (!WHATIF_DELTA) {
    const baseAsrt = BUNDLE?.assertion_report;
    const asrtHint =
      baseAsrt && baseAsrt.total > 0
        ? ` <span class="badge ${baseAsrt.failed > 0 ? 'b-block' : 'b-pass'}">Assertions: ${baseAsrt.passed}/${baseAsrt.total} PASS</span>`
        : '';
    ban.innerHTML = `<div style="font-size:12px;"><strong class="text-vpn" style="font-weight:600;">WHAT-IF SANDBOX</strong> ${readOnlyBadge} — Create, edit, toggle, reorder, or remove rules in memory to preview impact.${asrtHint}</div>
      <div class="subbar-group">${newRuleBtn}${stagePushBtn}${exportBtn}<button type="button" class="btn btn-sm" data-action="reset-whatif">Reset</button></div>`;
    return;
  }
  const d = WHATIF_DELTA;
  const diff = d.score_after - d.score_before;
  const diffCls = diff > 0 ? 'text-allow' : diff < 0 ? 'text-block' : 'text-muted';
  const matTxt = d.matrix_deltas.length
    ? d.matrix_deltas.slice(0, 3).map((m) => `${zoneShort(m.src_zone)}→${zoneShort(m.dst_zone)}: ${m.before}→${m.after}`).join(' · ')
    : 'No matrix cells flipped';
  const regs = d.assertion_regressions || [];
  const fixes = d.assertion_fixes || [];
  const asrtAfter = d.assertions_after || { total: 0, passed: 0, failed: 0 };
  const asrtBadge =
    asrtAfter.total > 0
      ? `<span class="badge ${regs.length > 0 ? 'b-regression' : asrtAfter.failed > 0 ? 'b-block' : 'b-pass'}">Assertions: ${asrtAfter.passed}/${asrtAfter.total} PASS${regs.length > 0 ? ` (${regs.length} REGRESSION${regs.length === 1 ? '' : 'S'})` : ''}</span>`
      : '';
  const fixBadge =
    fixes.length > 0
      ? `<span class="badge b-fixed">+${fixes.length} FIXED</span>`
      : '';
  const expDelta = d.exposure_delta;
  let expBadge = '';
  if (expDelta) {
    const newCrit = (expDelta.new_critical_or_high || []).length;
    const beforeAct = expDelta.before?.active_paths ?? 0;
    const afterAct = expDelta.after?.active_paths ?? 0;
    const expCls = newCrit > 0 ? 'b-regression' : afterAct < beforeAct ? 'b-pass' : 'b-info';
    expBadge = `<span class="badge ${expCls}">Exposure: ${beforeAct}→${afterAct}${newCrit > 0 ? ` (+${newCrit} CRIT/HIGH)` : ''}</span>`;
  }
  const regChips = regs.length
    ? `<div class="whatif-reg-strip">${regs
        .slice(0, 3)
        .map(
          (r) =>
            `<button type="button" class="whatif-reg-chip" data-focus-assertion="${escHtml(r.assertion_id)}" title="Click to inspect regressed assertion">PASS → FAIL: ${escHtml(r.name)}</button>`,
        )
        .join('')}${regs.length > 3 ? `<span class="badge b-block">+${regs.length - 3} more</span>` : ''}</div>`
    : '';
  ban.innerHTML = `<div style="display:flex; flex-direction:column; gap:6px; min-width:0;">
    ${consNoteHtml}
    <div class="mono" style="display:flex; gap:12px; align-items:center; flex-wrap:wrap; font-size:11.5px;">
      <strong class="text-vpn" style="font-weight:600;">DELTA</strong>
      ${readOnlyBadge}
      <span>Score: ${d.score_before} → <strong class="${diffCls}" style="font-weight:600;">${d.score_after} (${diff >= 0 ? '+' : ''}${diff})</strong></span>
      <span class="text-allow">Resolved: ${d.findings_resolved.length}</span>
      <span class="text-block">Added: ${d.findings_added.length}</span>
      <span class="text-cobalt">${escHtml(matTxt)}</span>
      ${expBadge}
      ${asrtBadge}
      ${fixBadge}
    </div>
    ${regChips}
  </div>
  <div class="subbar-group">${newRuleBtn}${stagePushBtn}${exportBtn}<button type="button" class="btn btn-sm" data-action="reset-whatif">Reset</button></div>`;
}

function setDecayFilter(mode, btn) {
  DECAY_FILTER = mode || 'all';
  document.querySelectorAll('#decayFilterGroup .pill').forEach((p) => {
    const active = p.getAttribute('data-decay-filter') === DECAY_FILTER;
    p.classList.toggle('active', active);
    p.setAttribute('aria-pressed', active ? 'true' : 'false');
  });
  if (btn) btn.classList.add('active');
  renderRules();
}

function togglePruneMode() {
  if (!BUNDLE) return;
  PRUNE_ONLY = !PRUNE_ONLY;
  document.getElementById('btnPrune').classList.toggle('btn-primary', PRUNE_ONLY);
  const ban = document.getElementById('pruneBanner');
  ban.classList.toggle('hidden', !PRUNE_ONLY);
  if (PRUNE_ONLY) {
    const pruneIds = getPruneRuleIds();
    const zeroCount = (BUNDLE.rule_activity || []).filter((a) => a.status === 'zero_hit').length;
    const consCount = (BUNDLE.consolidations || []).length;
    ban.innerHTML = `<span><strong class="text-warn" style="font-weight:600;">Safe-to-Prune:</strong> ${pruneIds.size} shadowed, duplicate, disabled, or zero-hit rules${zeroCount ? ` (${zeroCount} live zero-hit)` : ''}${consCount ? ` · ${consCount} consolidation ${consCount === 1 ? 'suggestion' : 'suggestions'}` : ''}.</span>
      <button type="button" class="btn btn-sm" id="btnCopyPrune" data-action="copy-prune">Copy Cleanup Checklist</button>`;
  }
  renderConsolidations();
  renderRules();
}

function getPruneRuleIds() {
  const codes = new Set(['SHADOWED_RULE', 'DUPLICATE_RULE', 'DISABLED_RULE', 'ZERO_HIT_RULE']);
  const ids = new Set((BUNDLE?.audit?.findings || []).filter((f) => codes.has(f.code)).map((f) => f.rule_id));
  (BUNDLE?.rule_activity || []).forEach((a) => {
    if (a.status === 'zero_hit') ids.add(a.rule_id);
  });
  return ids;
}

function renderConsolidations() {
  const panel = document.getElementById('consolidationPanel');
  if (!panel || !BUNDLE) return;
  const list = BUNDLE.consolidations || [];
  if (!list.length) {
    panel.classList.add('hidden');
    panel.innerHTML = '';
    return;
  }
  panel.classList.remove('hidden');
  const totalSaved = list.reduce((acc, c) => acc + (c.rules_saved || 0), 0);
  panel.innerHTML = `
    <div class="assertions-hdr">
      <div class="subbar-group">
        <h2 class="insp-sec" style="margin:0;">Rule Consolidation Suggestions</h2>
        <span class="badge b-info">${list.length} ${list.length === 1 ? 'group' : 'groups'} · saves ${totalSaved} ${totalSaved === 1 ? 'rule' : 'rules'}</span>
      </div>
      <span class="text-muted" style="font-size:11px;">Safe merges verified against intervening conflicting rules</span>
    </div>
    <div class="cons-grid">
      ${list
        .map((c) => {
          const orders = (c.rule_orders || []).map((o) => `#${o}`).join(', ');
          const kindLbl = c.kind === 'port_merge' ? 'Port Merge' : c.kind === 'src_host_merge' ? 'Source Host Merge' : 'Dest Host Merge';
          return `<div class="cons-card">
            <div class="cons-card-hdr">
              <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                <span class="badge b-${escHtml(c.action)}">${escHtml(c.action)}</span>
                <span class="chip">${escHtml(kindLbl)}</span>
                <span class="mono" style="font-weight:600;">${escHtml(zoneShort(c.interface))} (${escHtml(orders)})</span>
              </div>
              <button type="button" class="btn btn-sm btn-primary" data-preview-consolidation="${escHtml(c.id)}">Preview in What-If</button>
            </div>
            <div style="font-size:11.5px; color:var(--text-secondary);">${escHtml(c.summary)}</div>
            <div class="mono text-muted" style="font-size:10.5px;">Proposed alias: <strong class="text-accent">${escHtml(c.proposed_alias.name)}</strong> [${escHtml(c.proposed_alias.alias_type)}] = ${escHtml(c.proposed_alias.values.join(', '))}</div>
          </div>`;
        })
        .join('')}
    </div>`;
}

function toggleExposurePanel(forceShow = null) {
  EXPOSURE_OPEN = forceShow !== null ? !!forceShow : !EXPOSURE_OPEN;
  const panel = document.getElementById('exposurePanel');
  const btn = document.getElementById('btnExposureBoard');
  if (panel) panel.classList.toggle('hidden', !EXPOSURE_OPEN);
  if (btn) {
    btn.classList.toggle('btn-primary', EXPOSURE_OPEN);
    btn.setAttribute('aria-expanded', EXPOSURE_OPEN ? 'true' : 'false');
  }
  if (EXPOSURE_OPEN) renderExposureBoard();
}

function setExposureTierFilter(tier) {
  EXPOSURE_TIER_FILTER = tier || 'all';
  renderExposureBoard();
}

function renderExposureBoard() {
  const panel = document.getElementById('exposurePanel');
  const badge = document.getElementById('exposureBtnBadge');
  if (!BUNDLE?.exposure) return;
  const b = BUNDLE.exposure;
  const s = b.summary || {};
  if (badge) {
    const hiCrit = (s.critical || 0) + (s.high || 0);
    badge.textContent = String(s.active_paths ?? b.paths.length);
    badge.className = `badge ${s.critical > 0 ? 'b-block' : hiCrit > 0 ? 'b-medium' : 'b-pass'}`;
  }
  if (!panel || !EXPOSURE_OPEN) return;

  const filtered = (b.paths || []).filter((p) => {
    if (EXPOSURE_TIER_FILTER !== 'all' && p.risk_tier !== EXPOSURE_TIER_FILTER) return false;
    return true;
  });

  const tierPills = ['all', 'critical', 'high', 'medium', 'low']
    .map((t) => `<button type="button" class="pill ${EXPOSURE_TIER_FILTER === t ? 'active' : ''}" data-exposure-tier="${t}" aria-pressed="${EXPOSURE_TIER_FILTER === t ? 'true' : 'false'}">${t === 'all' ? 'All' : t.toUpperCase()}</button>`)
    .join('');

  const natNote = s.nat_data_available === false
    ? '<span class="chip text-warn">API snapshot: NAT forwards unavailable (showing WAN filter pass rules)</span>'
    : '';

  const rowsHtml = filtered.length
    ? filtered
        .map((p) => {
          const tierCls = p.risk_tier === 'critical' ? 'b-block' : p.risk_tier === 'high' ? 'b-medium' : p.risk_tier === 'medium' ? 'b-info' : 'b-pass';
          const hostsHtml = (p.target_hosts || [])
            .map((h) => `<span class="host-badge" title="${escHtml(h.hostname)}${h.domain ? '.' + escHtml(h.domain) : ''} (${escHtml(h.source)})">${escHtml(h.hostname)}</span>`)
            .join('');
          const riskyHtml = (p.high_risk_ports || [])
            .slice(0, 5)
            .map((hp) => `<span class="badge ${hp.severity === 'critical' ? 'b-block' : 'b-medium'}">${escHtml(hp.port)}/${escHtml(hp.service)}</span>`)
            .join(' ');
          const geoBadge = p.geoip_protected
            ? `<span class="badge b-pass">Geo-IP ${escHtml(p.geoip_mode || 'guard')}</span>`
            : '<span class="chip text-muted">No Geo-IP</span>';
          const logBadge = p.log_enabled
            ? '<span class="badge b-pass">Logged</span>'
            : '<span class="badge b-medium">Unlogged</span>';
          const statusBadge = !p.filter_permitted
            ? '<span class="chip text-muted">Unpermitted NAT / Shadowed</span>'
            : '';
          const kindChip = p.kind === 'nat_forward' ? 'NAT RDR' : 'WAN Pass';
          const inspectBtn = p.rule_id
            ? `<button type="button" class="btn btn-sm" data-jump-rule="${escHtml(p.rule_id)}">Inspect Rule</button>`
            : '';
          return `<div class="exposure-row tier-${escHtml(p.risk_tier)}">
            <div style="flex:1; min-width:0; display:flex; flex-direction:column; gap:4px;">
              <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
                <span class="badge ${tierCls}">${escHtml(p.risk_tier)}</span>
                <span class="chip">${escHtml(kindChip)}</span>
                <strong class="mono">${escHtml(zoneShort(p.interface))}:${escHtml(p.external_port)} (${escHtml(p.protocol)}) → ${escHtml(p.target)}${p.target_port ? ':' + escHtml(p.target_port) : ''}</strong>
                ${hostsHtml}
                ${statusBadge}
              </div>
              <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap; font-size:11px;">
                <span class="mono text-muted">Src: ${escHtml(p.source)}</span>
                ${logBadge}
                ${geoBadge}
                ${riskyHtml}
              </div>
              <div class="text-muted" style="font-size:11px;">${escHtml(p.description)}${p.reasons?.length ? ' — ' + escHtml(p.reasons.slice(0, 2).join('; ')) : ''}</div>
            </div>
            <div class="row-actions">
              <button type="button" class="btn btn-sm btn-primary" data-exposure-trace="${escHtml(p.id)}">Trace Packet</button>
              ${inspectBtn}
            </div>
          </div>`;
        })
        .join('')
    : '<div class="text-muted" style="font-size:12px; padding:8px 0;">No external exposure paths match the selected risk tier.</div>';

  panel.innerHTML = `
    <div class="assertions-hdr">
      <div class="subbar-group">
        <h2 class="insp-sec" style="margin:0;">External Exposure Board</h2>
        <div class="exposure-kpi-strip mono">
          <span class="badge b-block">Critical: ${s.critical || 0}</span>
          <span class="badge b-medium">High: ${s.high || 0}</span>
          <span class="badge b-info">Medium: ${s.medium || 0}</span>
          <span class="badge b-pass">Low: ${s.low || 0}</span>
          <span class="chip">Geo-IP: ${s.geoip_protected_count || 0}/${s.active_paths || 0}</span>
          <span class="chip">Unlogged: ${s.unlogged_count || 0}</span>
          ${natNote}
        </div>
      </div>
      <div class="subbar-group">
        <div class="pill-group" role="group" aria-label="Filter exposure risk tier">${tierPills}</div>
        <button type="button" class="btn btn-icon-sm" data-action="toggle-exposure" aria-label="Close exposure board">×</button>
      </div>
    </div>
    <div class="exposure-list">${rowsHtml}</div>`;
}

function prefillSimFromExposure(pathId) {
  const p = (BUNDLE?.exposure?.paths || []).find((x) => x.id === pathId);
  if (!p) return;
  SIM_INITIALIZED = true;
  switchTabByName('sim');
  const iface = p.interface.split(',')[0].trim();
  if (zoneObj(iface)) document.getElementById('simIface').value = iface;
  const srcIp = /^\d+\./.test(p.source) ? p.source.split('/')[0] : '198.51.100.25';
  const wanObj = zoneObj(iface);
  const dstIp = p.kind === 'nat_forward'
    ? (wanObj?.ip_address || sampleIpForZone(iface))
    : (/^\d+\./.test(p.target) ? p.target.split('/')[0] : (wanObj?.ip_address || sampleIpForZone(iface)));
  const portMatch = String(p.external_port || '').match(/\d+/);
  const port = portMatch ? Number(portMatch[0]) : 443;
  const proto = p.protocol === 'udp' || p.protocol === 'icmp' ? p.protocol : 'tcp';
  document.getElementById('simSrc').value = srcIp;
  document.getElementById('simDst').value = dstIp;
  document.getElementById('simProto').value = proto;
  document.getElementById('simPort').value = proto === 'icmp' ? '' : String(port);
  syncSimHostHints();
  runSim();
}

// ---- Host Directory Drawer & Import ----
function openHostDirDrawer() {
  renderHostDirList();
  openModal('hostDirDialog');
}

function renderHostDirList() {
  const listEl = document.getElementById('hostDirList');
  const sumEl = document.getElementById('hostDirSummary');
  if (!listEl) return;
  const q = (document.getElementById('hostDirSearch')?.value || '').trim().toLowerCase();
  const all = [...HOST_MAP.values()].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
  const filtered = all.filter((h) => {
    if (!q) return true;
    return `${h.ip} ${h.hostname} ${h.domain} ${h.source} ${h.mac || ''} ${h.notes || ''}`.toLowerCase().includes(q);
  });
  if (sumEl) {
    sumEl.textContent = `${filtered.length}/${all.length} hosts (${PERSISTED_HOST_IPS.size} persisted)`;
  }
  listEl.innerHTML = filtered
    .map((h) => {
      const canDelete = PERSISTED_HOST_IPS.has(normalizeHostIp(h.ip));
      return `<div class="host-dir-row mono">
        <div style="min-width:0;">
          <div><strong>${escHtml(h.hostname)}</strong>${h.domain ? `<span class="text-muted">.${escHtml(h.domain)}</span>` : ''} <span class="text-accent">${escHtml(h.ip)}</span> <span class="chip">${escHtml(h.source)}</span></div>
          ${h.mac || h.notes ? `<div class="text-muted" style="font-size:10.5px;">${h.mac ? `MAC: ${escHtml(h.mac)}` : ''}${h.mac && h.notes ? ' · ' : ''}${h.notes ? escHtml(h.notes) : ''}</div>` : ''}
        </div>
        ${canDelete ? `<button type="button" class="btn btn-sm btn-danger" data-delete-host="${escHtml(h.ip)}">Delete</button>` : '<span class="text-muted" style="font-size:10px;">from snapshot</span>'}
      </div>`;
    })
    .join('') || '<div class="text-muted" style="font-size:12px; padding:10px 0;">No host records yet. Import JSON, Pi-hole/DHCP export, or Tailscale status --json below.</div>';
}

async function submitHostImport(ev) {
  ev.preventDefault();
  const errEl = document.getElementById('hostImportErr');
  const btn = document.getElementById('btnHostImportSubmit');
  const raw = document.getElementById('hostImportJson')?.value?.trim() || '';
  const mode = document.getElementById('hostImportMode')?.value || 'merge';
  if (!raw) {
    errEl.textContent = 'Paste or load a JSON host list first.';
    return;
  }
  errEl.textContent = '';
  btn.disabled = true;
  try {
    const res = await apiFetch(`/api/hosts/import?mode=${encodeURIComponent(mode)}`, {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: raw,
    });
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    const body = await res.json();
    document.getElementById('hostImportJson').value = '';
    showToast(`Imported ${body.imported} hosts (${body.format}).`, 'ok');
    await loadCurrent();
    renderHostDirList();
  } catch (err) {
    errEl.textContent = err?.message || 'Host import failed';
  } finally {
    btn.disabled = false;
  }
}

async function deleteHostNow(ip, btn) {
  if (btn) btn.disabled = true;
  try {
    const res = await apiFetch(`/api/hosts/${encodeURIComponent(ip)}`, {
      method: 'DELETE',
      headers: csrfHeaders(),
    });
    if (!res.ok) {
      showToast(`Delete host failed: ${await res.text()}`, 'error');
      return;
    }
    showToast(`Removed host ${ip}.`, 'ok');
    await loadCurrent();
    renderHostDirList();
  } catch (err) {
    showToast(`Delete host error: ${err?.message || 'timeout'}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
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
    if (DECAY_FILTER !== 'all') {
      const act = ACTIVITY_MAP.get(r.id);
      if (!act || act.status !== 'zero_hit') return false;
      if (DECAY_FILTER !== 'zero') {
        const minDays = Number(DECAY_FILTER);
        if (act.decay_days == null || act.decay_days < minDays) return false;
      }
    }
    if (ifaceF && !r.interface.toLowerCase().split(',').map((x) => x.trim()).includes(ifaceF)) return false;
    if (q) {
      const srcH = lookupHost(r.src);
      const dstH = lookupHost(r.dst);
      const hay = `${r.interface} ${r.src} ${srcH?.display || ''} ${r.dst} ${dstH?.display || ''} ${r.dst_port || ''} ${r.protocol} ${r.description}`.toLowerCase();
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
        const act = ACTIVITY_MAP.get(r.id);
        let decayBadge = '';
        if (act && act.status === 'zero_hit') {
          const daysNum = act.decay_days != null ? Number(act.decay_days) : null;
          const checkedNum = Number(act.stat_snapshots_checked || 0);
          decayBadge = `<span class="decay-badge decay-badge-zero" title="${daysNum != null ? `Zero hits for ${escHtml(daysNum)}d (${escHtml(checkedNum)} snapshots)` : 'Zero hits in current snapshot'}">${daysNum != null ? `${escHtml(daysNum)}d` : '0-hit'}</span>`;
        } else if (act && act.status === 'low_hit') {
          decayBadge = '<span class="decay-badge decay-badge-low">low</span>';
        }
        const hitHtml = pkts != null
          ? `<span class="bar-bg"><span class="bar-fill" style="width:${pct}%"></span></span>${pkts}${decayBadge}`
          : '<span class="text-muted" title="No live rule hit stats in snapshot">-</span>';
        const ifLabel = r.floating ? r.interface.split(',').map((x) => zoneShort(x.trim())).join(', ') : zoneShort(r.interface);
        const portCell = r.dst_port ? renderEndpointCell(r.dst_port, false) : '*';
        const toggleChk = WHATIF_ACTIVE
          ? `<input type="checkbox" ${r.enabled ? 'checked' : ''} data-whatif-toggle="${escHtml(r.id)}" aria-label="Enable rule ${escHtml(r.order)} in sandbox" style="margin-right:6px; vertical-align:middle;" />`
          : '';
        const diffState = whatIfRuleDiffState(r);
        const diffChip =
          diffState === 'new'
            ? '<span class="chip chip-new">NEW</span>'
            : diffState === 'edited'
              ? '<span class="chip chip-edited">EDITED</span>'
              : '';
        const rowClasses = [
          r.enabled ? '' : 'rule-disabled',
          diffState === 'new' ? 'whatif-new-row' : diffState === 'edited' ? 'whatif-edited-row' : '',
        ]
          .filter(Boolean)
          .join(' ');
        // Inline Edit + Up/Down + Overflow Menu when What-If Sandbox is active
        const actionBtns = WHATIF_ACTIVE
          ? `<button type="button" class="btn btn-sm" data-whatif-edit="${escHtml(r.id)}" aria-label="Edit rule ${escHtml(r.order)}" title="Edit rule fields">Edit</button>
             <button type="button" class="btn btn-icon-sm" data-whatif-move="${escHtml(r.id)}" data-move-dir="-1" aria-label="Move rule ${escHtml(r.order)} up" title="Move up">↑</button>
             <button type="button" class="btn btn-icon-sm" data-whatif-move="${escHtml(r.id)}" data-move-dir="1" aria-label="Move rule ${escHtml(r.order)} down" title="Move down">↓</button>
             <button type="button" class="btn btn-icon-sm" data-rule-menu="${escHtml(r.id)}" aria-haspopup="menu" aria-expanded="false" aria-label="More actions for rule ${escHtml(r.order)}" title="More actions">⋯</button>`
          : `<button type="button" class="btn btn-sm" data-sim-rule="${escHtml(r.id)}" title="Simulate matching packet">Test</button>`;

        return `<tr id="rule-row-${escHtml(r.id)}" class="${rowClasses}">
          <td data-label="#"><span class="cell-val">${toggleChk}${escHtml(r.order)}${diffChip}${r.floating ? '<span class="chip">FLT</span>' : ''}${r.automatic ? '<span class="chip">AUTO</span>' : ''}</span></td>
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
    <button type="button" class="menu-item" role="menuitem" data-whatif-edit="${escHtml(ruleId)}" data-close-menus="1">Edit Rule Fields</button>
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
  if (DECAY_FILTER !== 'all') {
    DECAY_FILTER = 'all';
    document.querySelectorAll('#decayFilterGroup .pill').forEach((p) => {
      const active = p.getAttribute('data-decay-filter') === 'all';
      p.classList.toggle('active', active);
      p.setAttribute('aria-pressed', active ? 'true' : 'false');
    });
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
      .map((n) => {
        const th = lookupHost(n.target);
        const thBadge = th ? ` <span class="host-badge" title="${escHtml(th.display)}">${escHtml(th.hostname)}</span>` : '';
        return `<div class="flow-row">
          <div style="display:flex; justify-content:space-between; margin-bottom:4px; gap:8px;">
            <strong class="mono">${escHtml(zoneShort(n.interface))}:${escHtml(n.dst_port || '*')} → ${escHtml(n.target)}:${escHtml(n.local_port || '*')}${thBadge}</strong>
            <span class="chip">${escHtml(n.protocol)}</span>
          </div>
          <div class="text-muted" style="font-size:11.5px;">${escHtml(n.description || 'Port forward')}</div>
        </div>`;
      })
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
            const th = lookupHost(n.target);
            const targetSub = th ? `${th.hostname}${n.description ? ' · ' + n.description : ''}` : (n.description || '');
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
              <text x="586" y="33" text-anchor="middle" fill="${th ? tok.accent : tok.muted}" font-size="8.8">${escHtml(targetSub.slice(0, 22))}</text>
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
          <td data-label="Platform"><span class="badge plat-badge ${escHtml(getPlatformMeta(s.platform).cls)}">${escHtml(getPlatformMeta(s.platform).label)}</span></td>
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

function resetSnapshotSessionState() {
  WHATIF_EVAL_SEQ++;
  clearWhatIfState();
  LAST_SIM = null;
  SIM_INITIALIZED = false;
  PENDING_ACCEPT = null;
  PENDING_XML_DOWNLOAD = null;
  STAGED_PUSH_RESP = null;
  if (ACTIVE_ROLLBACK) ACTIVE_ROLLBACK.finished = true;
  stopRollbackTimers();
  ACTIVE_ROLLBACK = null;
  EXPOSURE_TIER_FILTER = 'all';
  PRUNE_ONLY = false;
  DECAY_FILTER = 'all';
  const simOut = document.getElementById('simOutput');
  if (simOut) simOut.innerHTML = '';
}

async function selectSnap(id, goToTopo = false) {
  const seq = ++SNAP_SELECT_SEQ;
  const hdrSel = document.getElementById('hdrSnapSelect');
  const prevVal = BUNDLE?.snapshot_id != null ? String(BUNDLE.snapshot_id) : '';
  try {
    const res = await apiFetch(`/api/snapshots/${id}/select?profile=${encodeURIComponent(COMPLIANCE_PROFILE)}`, {
      method: 'POST',
      headers: csrfHeaders(),
    });
    if (seq !== SNAP_SELECT_SEQ) return;
    if (!res.ok) {
      if (hdrSel) hdrSel.value = prevVal;
      showToast(`Snapshot select failed: ${await res.text()}`, 'error');
      return;
    }
    BUNDLE = await res.json();
    resetSnapshotSessionState();
    renderAll();
    if (goToTopo) switchTabByName('topo');
    showToast(`Loaded snapshot #${id}.`, 'ok', 2200);
  } catch (err) {
    if (seq !== SNAP_SELECT_SEQ) return;
    if (hdrSel) hdrSel.value = prevVal;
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
  const saveBtn = document.getElementById('btnSaveAlert');
  const form = document.getElementById('alertForm');
  const setAlertDisabled = (dis) => {
    if (saveBtn) saveBtn.disabled = dis;
    form?.querySelectorAll('input, select').forEach((el) => { el.disabled = dis; });
  };
  msg.textContent = '';
  setAlertDisabled(true);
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
      setAlertDisabled(false);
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

// ---- Git-Ops Drift Backups ----
function formatGitOpsTimestamp(iso) {
  if (!iso) return 'Never';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch (_) {
    return iso;
  }
}

function renderGitOpsCard(cfg) {
  if (!cfg) return;
  const el = (id) => document.getElementById(id);
  if (el('goEnabled')) el('goEnabled').checked = !!cfg.enabled;
  if (el('goAutoCommit')) el('goAutoCommit').checked = !!cfg.auto_commit_on_drift;
  if (el('goAutoPush')) el('goAutoPush').checked = !!cfg.auto_push;
  if (el('goRepoSubdir')) el('goRepoSubdir').value = cfg.repo_subdir || '';
  if (el('goBranch')) el('goBranch').value = cfg.branch || 'main';
  if (el('goAuthorName')) el('goAuthorName').value = cfg.author_name || 'Gateview Git-Ops';
  if (el('goAuthorEmail')) el('goAuthorEmail').value = cfg.author_email || 'gateview@localhost';

  const pill = el('gitopsStatePill');
  if (pill) {
    pill.textContent = cfg.enabled ? (cfg.auto_push ? 'Enabled (Auto-Push)' : 'Enabled (Local)') : 'Disabled';
    pill.className = `pill-badge ${cfg.enabled ? 'badge-ok' : ''}`;
  }
  const shaEl = el('goLastSha');
  if (shaEl) {
    const sha = cfg.last_commit_sha || '';
    shaEl.textContent = sha ? sha.slice(0, 8) : '—';
    shaEl.title = sha || 'No commits recorded yet';
  }
  const atEl = el('goLastAt');
  if (atEl) {
    atEl.textContent = formatGitOpsTimestamp(cfg.last_commit_at);
  }
  const errEl = el('goLastErr');
  if (errEl) {
    if (cfg.last_error) {
      errEl.textContent = cfg.last_error;
      errEl.classList.remove('hidden');
    } else {
      errEl.textContent = '';
      errEl.classList.add('hidden');
    }
  }
}

async function loadGitOpsConfig() {
  try {
    const res = await apiFetch('/api/gitops/config');
    if (!res.ok) return;
    const cfg = await res.json();
    renderGitOpsCard(cfg);
  } catch (_) {
    // Non-fatal on initial load
  }
}

async function saveGitOpsConfig(ev) {
  ev.preventDefault();
  const btn = document.getElementById('btnSaveGitOps');
  const msg = document.getElementById('goMsg');
  if (btn) btn.disabled = true;
  if (msg) { msg.className = 'form-msg'; msg.textContent = 'Saving...'; }
  const payload = {
    enabled: !!document.getElementById('goEnabled')?.checked,
    auto_commit_on_drift: !!document.getElementById('goAutoCommit')?.checked,
    auto_push: !!document.getElementById('goAutoPush')?.checked,
    repo_subdir: (document.getElementById('goRepoSubdir')?.value || '').trim(),
    branch: (document.getElementById('goBranch')?.value || 'main').trim(),
    author_name: (document.getElementById('goAuthorName')?.value || '').trim(),
    author_email: (document.getElementById('goAuthorEmail')?.value || '').trim(),
  };
  try {
    const res = await apiFetch('/api/gitops/config', {
      method: 'PUT',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(payload),
    });
    if (res.ok) {
      const saved = await res.json();
      renderGitOpsCard(saved);
      if (msg) msg.textContent = 'Git-Ops config saved.';
      showToast('Git-Ops drift backup settings saved.', 'ok');
    } else {
      const errText = await res.text();
      if (msg) { msg.className = 'form-err'; msg.textContent = errText; }
      showToast(`Git-Ops config error: ${errText}`, 'error');
    }
  } catch (err) {
    if (msg) { msg.className = 'form-err'; msg.textContent = err?.message || 'timeout'; }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function runGitOpsNow() {
  const btn = document.getElementById('btnGitOpsRun');
  const msg = document.getElementById('goMsg');
  if (btn) btn.disabled = true;
  if (msg) { msg.className = 'form-msg'; msg.textContent = 'Writing sanitized snapshot...'; }
  try {
    const res = await apiFetch('/api/gitops/run', {
      method: 'POST',
      headers: csrfHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ reason: 'manual console backup' }),
    });
    if (res.ok) {
      const data = await res.json();
      if (data.config) renderGitOpsCard(data.config);
      const r = data.result || {};
      const shortSha = r.commit_sha ? ` (${r.commit_sha.slice(0, 8)})` : '';
      const text = r.committed
        ? `Committed${shortSha}${r.pushed ? ' and pushed' : ''}.`
        : (r.message || 'No tracked changes.');
      if (msg) msg.textContent = text;
      showToast(text, r.committed ? 'ok' : 'info');
    } else {
      const errText = await res.text();
      if (msg) { msg.className = 'form-err'; msg.textContent = errText; }
      showToast(`Git-Ops backup failed: ${errText}`, 'error');
      loadGitOpsConfig();
    }
  } catch (err) {
    if (msg) { msg.className = 'form-err'; msg.textContent = err?.message || 'timeout'; }
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function logoutSession() {
  try {
    await apiFetch('/api/auth/logout', {
      method: 'POST',
      headers: csrfHeaders(),
    });
  } catch (_) {
    // Navigate to login regardless
  }
  window.location.assign('/login');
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
  const dz = document.getElementById('xmlDropzone');
  if (!file || UPLOAD_IN_FLIGHT) return;
  UPLOAD_IN_FLIGHT = true;
  dz?.setAttribute('aria-busy', 'true');
  errEl.textContent = '';
  try {
    const configText = await file.text();
    const client = document.getElementById('uploadClientName')?.value?.trim() || '';
    const jsonPayload = JSON.stringify({ config: configText, filename: file.name, client_name: client });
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
            'Content-Type': 'text/plain; charset=utf-8',
            'X-Gateview-Filename': file.name.replace(/[^\x20-\xff]/g, '_'),
            'X-Gateview-Client': client.replace(/[^\x20-\xff]/g, '_'),
          }),
          body: configText,
        };
    const res = await apiFetch('/api/upload-config', reqInit, 30000);
    if (!res.ok) {
      errEl.textContent = await res.text();
      return;
    }
    BUNDLE = await res.json();
    resetSnapshotSessionState();
    closeModal('connectDialog');
    renderAll();
    loadSnapshots();
    showToast(`Uploaded ${file.name} (${getPlatformMeta(BUNDLE.snapshot?.platform).label}).`, 'ok');
  } catch (err) {
    errEl.textContent = `Upload failed: ${err?.message || 'network timeout'}`;
  } finally {
    UPLOAD_IN_FLIGHT = false;
    dz?.removeAttribute('aria-busy');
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
    clearWhatIfState();
    LAST_SIM = null;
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
  document.getElementById('gitopsForm')?.addEventListener('submit', saveGitOpsConfig);

  const authMeta = document.querySelector('meta[name="gateview-auth"]')?.getAttribute('content') || '';
  if (authMeta.includes('token')) {
    document.getElementById('btnSignOut')?.classList.remove('hidden');
  }
  document.getElementById('assertionForm')?.addEventListener('submit', submitAssertionForm);
  document.getElementById('assertionImportForm')?.addEventListener('submit', submitAssertionImport);
  document.getElementById('hostImportForm')?.addEventListener('submit', submitHostImport);
  document.getElementById('ruleEditorForm')?.addEventListener('submit', submitRuleEditorForm);
  document.getElementById('reFloating')?.addEventListener('change', syncRuleEditorFloatingState);
  document.getElementById('pushTargetSelect')?.addEventListener('change', refreshStagedPushPlan);
  document.getElementById('pushOverrideAck')?.addEventListener('change', updatePushLiveButtonLock);
  // close listener on stagedPushDialog is handled centrally inside bindDialogs()
  document.getElementById('hostDirSearch')?.addEventListener('input', debounce(renderHostDirList, 150));
  document.getElementById('simSrc')?.addEventListener('input', syncSimHostHints);
  document.getElementById('simDst')?.addEventListener('input', syncSimHostHints);
  document.getElementById('hostImportFile')?.addEventListener('change', async (ev) => {
    const input = ev.target;
    const f = input?.files?.[0];
    if (!f) return;
    try {
      document.getElementById('hostImportJson').value = await f.text();
      document.getElementById('hostImportErr').textContent = '';
    } catch (err) {
      document.getElementById('hostImportErr').textContent = `Failed reading file: ${err?.message || 'error'}`;
    } finally {
      input.value = '';
    }
  });
  document.getElementById('asrtProto')?.addEventListener('change', syncAssertionPortState);
  document.getElementById('asrtImportFile')?.addEventListener('change', async (ev) => {
    const input = ev.target;
    const f = input?.files?.[0];
    if (!f) return;
    try {
      document.getElementById('asrtImportJson').value = await f.text();
      document.getElementById('asrtImportErr').textContent = '';
    } catch (err) {
      document.getElementById('asrtImportErr').textContent = `Failed reading file: ${err?.message || 'error'}`;
    } finally {
      input.value = '';
    }
  });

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

    const wiEdit = t.closest('[data-whatif-edit]');
    if (wiEdit) {
      openRuleEditorModal(wiEdit.getAttribute('data-whatif-edit'));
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

    const asrtEdit = t.closest('[data-assertion-edit]');
    if (asrtEdit) {
      openAssertionModal(asrtEdit.getAttribute('data-assertion-edit'));
      return;
    }
    const focusAsrt = t.closest('[data-focus-assertion]');
    if (focusAsrt) {
      focusAssertionRow(focusAsrt.getAttribute('data-focus-assertion'));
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

    const decayF = t.closest('[data-decay-filter]');
    if (decayF) { setDecayFilter(decayF.getAttribute('data-decay-filter'), decayF); return; }
    const prevCons = t.closest('[data-preview-consolidation]');
    if (prevCons) { previewConsolidationInWhatIf(prevCons.getAttribute('data-preview-consolidation')); return; }
    const expTier = t.closest('[data-exposure-tier]');
    if (expTier) { setExposureTierFilter(expTier.getAttribute('data-exposure-tier')); return; }
    const expTrace = t.closest('[data-exposure-trace]');
    if (expTrace) { prefillSimFromExposure(expTrace.getAttribute('data-exposure-trace')); return; }
    const delHost = t.closest('[data-delete-host]');
    if (delHost) { deleteHostNow(delHost.getAttribute('data-delete-host'), delHost); return; }

    // Named actions
    const actEl = t.closest('[data-action]');
    if (actEl) {
      const a = actEl.getAttribute('data-action');
      if (a === 'retry-load') loadCurrent();
      else if (a === 'jump-audit') { switchTabByName('rules'); document.getElementById('rulesTopStrip').classList.remove('hidden'); }
      else if (a === 'open-alias-drawer') openAliasNatDrawer();
      else if (a === 'open-host-drawer') openHostDirDrawer();
      else if (a === 'toggle-exposure') toggleExposurePanel();
      else if (a === 'export-svg') { closeMenus(); if (typeof exportTopoSvg === 'function') exportTopoSvg(); }
      else if (a === 'export-drawio') { closeMenus(); if (typeof exportTopoDrawio === 'function') exportTopoDrawio(); }
      else if (a === 'topo-fit') fitTopoView();
      else if (a === 'topo-reset') clearTopoFocus();
      else if (a === 'toggle-whatif') toggleWhatIfMode();
      else if (a === 'whatif-new-rule') openRuleEditorModal(null);
      else if (a === 'whatif-stage-push') openStagedPushModal();
      else if (a === 'close-staged-push') closeStagedPushModal();
      else if (a === 'push-copy-snippet') copyStagedPushSnippet();
      else if (a === 'push-probe-now') probeStagedPushNow();
      else if (a === 'push-confirm-now') confirmStagedPushNow();
      else if (a === 'refresh-push-audit') loadPushAudit();
      else if (a === 'toggle-assertions') toggleAssertionsPanel();
      else if (a === 'assertion-add') openAssertionModal();
      else if (a === 'assertion-run') runAllAssertionsNow();
      else if (a === 'assertion-import-open') openAssertionImportModal();
      else if (a === 'assertion-export') exportAssertionsSuite();
      else if (a === 'save-sim-assertion') saveLastSimAsAssertion();
      else if (a === 'toggle-prune') togglePruneMode();
      else if (a === 'toggle-rules-top') document.getElementById('rulesTopStrip').classList.toggle('hidden');
      else if (a === 'export-xml') exportPatchedXml();
      else if (a === 'reset-whatif') resetWhatIf();
      else if (a === 'copy-prune') copyPruneChecklist();
      else if (a === 'sync-all') syncAllTargets();
      else if (a === 'open-alerts') openAlertModal();
      else if (a === 'reset-alerts') resetAlertDefaults();
      else if (a === 'test-alert') testAlertWebhook();
      else if (a === 'gitops-run') runGitOpsNow();
      else if (a === 'auth-logout') logoutSession();
      else if (a === 'reload-page') window.location.reload();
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

  // Delegated change for What-If & Policy Assertion checkboxes
  document.addEventListener('change', (ev) => {
    const chk = ev.target.closest('[data-whatif-toggle]');
    if (chk) {
      whatIfToggleRule(chk.getAttribute('data-whatif-toggle'));
      return;
    }
    const asrtChk = ev.target.closest('[data-assertion-toggle]');
    if (asrtChk) {
      toggleAssertionEnabled(asrtChk.getAttribute('data-assertion-toggle'), !!asrtChk.checked);
    }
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
