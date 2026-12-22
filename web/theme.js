// Gateview synchronous theme bootstrap (runs in <head> to prevent FOUC)
(function () {
  var root = document.documentElement;
  var saved = null;
  try {
    saved = localStorage.getItem('gateview-theme');
  } catch (e) {
    saved = null;
  }
  var theme = saved === 'light' || saved === 'dark' ? saved : 'dark';
  root.setAttribute('data-theme', theme);
  try {
    if (localStorage.getItem('gateview.rail.expanded') === '1') {
      root.classList.add('rail-pref-expanded');
    }
  } catch (e) {
    root.classList.remove('rail-pref-expanded');
  }
})();

window.reducedMotionMql = window.matchMedia('(prefers-reduced-motion: reduce)');

window.getThemeTokens = function () {
  var s = getComputedStyle(document.documentElement);
  var isLight = document.documentElement.getAttribute('data-theme') === 'light';
  var v = function (name, fallback) {
    var val = s.getPropertyValue(name);
    return (val ? val.trim() : '') || fallback;
  };
  return {
    isLight: isLight,
    bgRail: v('--bg-rail', isLight ? '#e8edf2' : '#090d11'),
    bg: v('--bg', isLight ? '#f3f5f7' : '#0f151b'),
    surface: v('--surface', isLight ? '#ffffff' : '#151d26'),
    raised: v('--raised', isLight ? '#dce3ea' : '#1d2733'),
    border: v('--border', isLight ? 'rgba(15, 23, 42, 0.12)' : 'rgba(237, 242, 247, 0.09)'),
    borderStrong: v('--border-strong', isLight ? 'rgba(15, 23, 42, 0.22)' : 'rgba(237, 242, 247, 0.16)'),
    text: v('--text', isLight ? '#0f172a' : '#edf2f7'),
    textSecondary: v('--text-secondary', isLight ? '#334155' : '#a8b6c7'),
    muted: v('--muted', isLight ? '#475569' : '#8f9eae'),
    accent: v('--accent', isLight ? '#115e59' : '#2dd4bf'),
    accentFg: v('--accent-fg', isLight ? '#ffffff' : '#042f2e'),
    cobalt: v('--cobalt', isLight ? '#075985' : '#38bdf8'),
    allow: v('--allow', isLight ? '#065f46' : '#4ade80'),
    block: v('--block', isLight ? '#9f1239' : '#fb7185'),
    orange: v('--orange', isLight ? '#9a3412' : '#fb923c'),
    warn: v('--warn', isLight ? '#78350f' : '#fbbf24'),
    vpn: v('--vpn', isLight ? '#6d28d9' : '#c084fc'),
    accentSoft: v('--accent-soft', isLight ? 'rgba(17, 94, 89, 0.10)' : 'rgba(45, 212, 191, 0.12)'),
    cobaltSoft: v('--cobalt-soft', isLight ? 'rgba(7, 89, 133, 0.10)' : 'rgba(56, 189, 248, 0.12)'),
    allowSoft: v('--allow-soft', isLight ? 'rgba(6, 95, 70, 0.10)' : 'rgba(74, 222, 128, 0.12)'),
    blockSoft: v('--block-soft', isLight ? 'rgba(159, 18, 57, 0.10)' : 'rgba(251, 113, 133, 0.12)'),
    warnSoft: v('--warn-soft', isLight ? 'rgba(120, 53, 15, 0.10)' : 'rgba(251, 191, 36, 0.12)'),
    vpnSoft: v('--vpn-soft', isLight ? 'rgba(109, 40, 217, 0.10)' : 'rgba(192, 132, 252, 0.12)'),
    canvas: v('--bg-canvas', isLight ? '#e9eef3' : '#0b1015'),
    ocean: v('--map-ocean', isLight ? '#dbe5f0' : '#0d141c'),
    land: v('--map-land', isLight ? '#c3d0de' : '#1b2633'),
    landStroke: v('--map-land-stroke', isLight ? 'rgba(15, 23, 42, 0.30)' : 'rgba(168, 182, 199, 0.28)'),
    graticule: v('--map-graticule', isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(45, 212, 191, 0.07)'),
    globeRim: v('--map-rim', isLight ? 'rgba(17, 94, 89, 0.42)' : 'rgba(45, 212, 191, 0.36)'),
    labelBg: v('--label-bg', isLight ? 'rgba(255, 255, 255, 0.92)' : 'rgba(9, 13, 17, 0.90)'),
    nodeBg: v('--node-bg', isLight ? '#ffffff' : '#151d26'),
    nodeFocusBg: v('--node-focus-bg', isLight ? '#dce3ea' : '#1d2733'),
    mono: v('--mono', 'ui-monospace, Menlo, monospace'),
    sans: v('--sans', '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'),
  };
};
