/* ==========================================================================
   OpenBase core — API client, router, UI kit, canvas charts, realtime client.
   Vanilla JS, no framework, no build step.
   ========================================================================== */
'use strict';

const OB = { version: '1.0.0' };
window.OB = OB;

/* --------------------------------------------------------------------------
   Storage
   -------------------------------------------------------------------------- */
OB.store = {
  get(k, def) {
    try { const v = localStorage.getItem('ob_' + k); return v === null ? def : JSON.parse(v); } catch { return def; }
  },
  set(k, v) { try { localStorage.setItem('ob_' + k, JSON.stringify(v)); } catch {} },
  del(k) { try { localStorage.removeItem('ob_' + k); } catch {} },
};

/* --------------------------------------------------------------------------
   API client — fetch wrapper with automatic token refresh
   -------------------------------------------------------------------------- */
OB.api = async function (method, path, body, opts = {}) {
  method = method.toUpperCase();
  const headers = opts.headers || {};
  if (body !== undefined && !(body instanceof FormData) && !(body instanceof Blob) && !(body instanceof ArrayBuffer)) {
    headers['Content-Type'] = 'application/json';
  }
  const token = OB.store.get('token');
  if (token) headers['Authorization'] = 'Bearer ' + token;

  const doFetch = () => fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : (body instanceof FormData || body instanceof Blob || body instanceof ArrayBuffer ? body : JSON.stringify(body)),
  });

  let resp = await doFetch();
  // one automatic refresh attempt on 401
  if (resp.status === 401 && !opts.noRetry && OB.store.get('refresh')) {
    const ok = await OB.refreshTokens();
    if (ok) {
      headers['Authorization'] = 'Bearer ' + OB.store.get('token');
      resp = await doFetch();
    }
  }
  let data = null;
  const ct = resp.headers.get('content-type') || '';
  if (ct.includes('json')) { try { data = await resp.json(); } catch { data = null; } }
  else { data = await resp.blob(); }
  if (!resp.ok) {
    const err = (data && data.error) || {};
    const e = new Error(err.message || ('HTTP ' + resp.status));
    e.status = resp.status; e.code = err.code || 'error'; e.body = data;
    throw e;
  }
  return data;
};

OB.refreshTokens = async function () {
  try {
    const resp = await fetch('/api/auth/refresh', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: OB.store.get('refresh') }),
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    OB.store.set('token', data.access_token);
    OB.store.set('refresh', data.refresh_token);
    OB.user = data.user;
    return true;
  } catch { return false; }
};

OB.logout = async function () {
  const refresh = OB.store.get('refresh');
  if (refresh) { try { await fetch('/api/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: refresh }) }); } catch {} }
  OB.store.del('token'); OB.store.del('refresh');
  OB.user = null;
  location.hash = '#/login';
};

/* --------------------------------------------------------------------------
   Router
   -------------------------------------------------------------------------- */
OB.routes = [];
OB.addRoute = (pattern, render) => { OB.routes.push({ pattern, render }); };
OB.parseHash = function () {
  const raw = (location.hash || '#/overview').slice(1);
  const [path, qs] = raw.split('?');
  const params = {};
  new URLSearchParams(qs || '').forEach((v, k) => { params[k] = v; });
  return { path: path || '/overview', params };
};
OB.matchRoute = function (path) {
  for (const r of OB.routes) {
    const patSegs = r.pattern.split('/').filter(Boolean);
    const pathSegs = path.split('/').filter(Boolean);
    if (patSegs.length !== pathSegs.length) continue;
    const params = {};
    let ok = true;
    for (let i = 0; i < patSegs.length; i++) {
      if (patSegs[i].startsWith(':')) params[patSegs[i].slice(1)] = decodeURIComponent(pathSegs[i]);
      else if (patSegs[i] !== pathSegs[i]) { ok = false; break; }
    }
    if (ok) return { route: r, params };
  }
  return null;
};
OB.nav = (path) => { location.hash = '#' + path; };
OB.renderRoute = async function () {
  const { path, params } = OB.parseHash();
  OB.currentPath = path;
  const m = OB.matchRoute(path);
  const root = OB.contentEl || document.getElementById('app');
  if (!m) { root.innerHTML = ''; root.appendChild(OB.ui.empty('Page not found', 'The route ' + path + ' does not exist.')); OB.updateNav(); return; }
  // path params (e.g. :table) take precedence; query params are also passed
  const allParams = Object.assign({}, params, m.params);
  try { await m.route.render(root, allParams); }
  catch (e) {
    console.error(e);
    root.innerHTML = '';
    root.appendChild(OB.ui.empty('Something went wrong', e.message || String(e)));
  }
  OB.updateNav();
};

/* --------------------------------------------------------------------------
   DOM helpers
   -------------------------------------------------------------------------- */
OB.el = function (tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'html') node.innerHTML = v;
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
      else if (k === 'value') node.value = v;
      else if (k === 'checked') node.checked = !!v;
      else if (k === 'disabled') node.disabled = !!v;
      else if (k === 'dataset') Object.assign(node.dataset, v);
      else node.setAttribute(k, v);
    }
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(c instanceof Node ? c : document.createTextNode(c));
  }
  return node;
};
OB.clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };

/* --------------------------------------------------------------------------
   Icons (outline style, 15px grid)
   -------------------------------------------------------------------------- */
OB.icon = function (name, size) {
  const paths = {
    home: '<path d="M3 9.5 12 3l9 6.5V21h-6v-6h-6v6H3z"/>',
    database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    table: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 10v10M15 10v10"/>',
    sql: '<path d="m8 6-5 6 5 6M16 6l5 6-5 6M14 4l-4 16"/>',
    users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.7-3.3 3.4-5 6.5-5s5.8 1.7 6.5 5"/><circle cx="17.5" cy="9" r="2.6"/><path d="M15.5 14.6c2.9.1 5.1 1.6 5.9 4.4"/>',
    key: '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16 7l3 3M13.5 9.5l3 3"/>',
    storage: '<path d="M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z"/><path d="M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    bolt: '<path d="M13 2 4.5 13.5H11L9.5 22 19 9.5h-6.5z"/>',
    chip: '<rect x="7" y="7" width="10" height="10" rx="2"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5.5 5.5 7 7M17 7l1.5-1.5M5.5 18.5 7 17M17 17l1.5 1.5"/>',
    api: '<path d="M8 3H5a2 2 0 0 0-2 2v3m18 0V5a2 2 0 0 0-2-2h-3m0 18h3a2 2 0 0 0 2-2v-3M3 16v3a2 2 0 0 0 2 2h3"/>',
    flow: '<rect x="3" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="16" width="7" height="5" rx="1.5"/><path d="M6.5 8v5a3 3 0 0 0 3 3H14"/>',
    pulse: '<path d="M3 12h4l2-6 4 12 2-6h6"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M4.8 4.8l2.1 2.1M17.1 17.1l2.1 2.1M2.5 12h3M18.5 12h3M4.8 19.2l2.1-2.1M17.1 6.9l2.1-2.1"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
    trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 15h10l1-15M10 11v6M14 11v6"/>',
    edit: '<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
    download: '<path d="M12 3v12m0 0-4-4m4 4 4-4M4 21h16"/>',
    upload: '<path d="M12 15V3m0 0L8 7m4-4 4 4M4 21h16"/>',
    play: '<path d="M6 4l14 8-14 8z"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6"/>',
    x: '<path d="M6 6l12 12M18 6 6 18"/>',
    check: '<path d="m4 12.5 5 5L20 6.5"/>',
    alert: '<path d="M12 3 2 20h20zM12 9v5M12 17.5v.5"/>',
    folder: '<path d="M3 6a1.5 1.5 0 0 1 1.5-1.5H9l2 2.5h8.5A1.5 1.5 0 0 1 21 8.5V18a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 18z"/>',
    file: '<path d="M6 2h8l5 5v15H6zM14 2v5h5"/>',
    copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    external: '<path d="M14 4h6v6M20 4 11 13M20 14v6H4V4h6"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    send: '<path d="m22 2-11 11M22 2 15 22l-4-9-9-4z"/>',
    pause: '<path d="M7 5v14M17 5v14"/>',
    star: '<path d="m12 3 2.7 5.8 6.3.8-4.6 4.3 1.2 6.1L12 17l-5.6 3 1.2-6.1L3 9.6l6.3-.8z"/>',
    shield: '<path d="M12 2 4 5.5v5c0 5 3.4 9.3 8 11.5 4.6-2.2 8-6.5 8-11.5v-5z"/>',
    link: '<path d="M10 14a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1.2 1.1M14 10a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7L12.7 17"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    wifi: '<path d="M2 9a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0"/><circle cx="12" cy="19.5" r="1.2"/>',
    book: '<path d="M4 4a2 2 0 0 1 2-2h14v18H6a2 2 0 0 0-2 2zM4 20a2 2 0 0 1 2-2h14"/>',
    db_backup: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="m16.5 10 2 2-4 4-2-2z"/>',
    chart: '<path d="M3 3v18h18M8 16V9M13 16V6M18 16v-4"/>',
    branch: '<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="8" r="2.5"/><path d="M6 8.5v7M8.2 7.2 15.6 8M15 10.2c-3 3.5-4 3.8-6.5 6.5"/>',
  };
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', size || 15);
  svg.setAttribute('height', size || 15);
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.7');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.innerHTML = paths[name] || paths.alert;
  return svg;
};

/* --------------------------------------------------------------------------
   Formatting
   -------------------------------------------------------------------------- */
OB.fmt = {
  bytes(n) {
    if (n === null || n === undefined || isNaN(n)) return '—';
    if (n < 1024) return n + ' B';
    const units = ['KB', 'MB', 'GB', 'TB'];
    let i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < units.length - 1);
    return n.toFixed(n >= 100 ? 0 : 1) + ' ' + units[i];
  },
  num(n) {
    if (n === null || n === undefined) return '—';
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(1) + 'k';
    return String(n);
  },
  ago(iso) {
    if (!iso) return 'never';
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (isNaN(s)) return '—';
    if (s < 5) return 'just now';
    if (s < 60) return Math.floor(s) + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  },
  date(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  },
  ms(v) {
    if (v === null || v === undefined) return '—';
    if (v < 1) return Math.round(v * 1000) + 'µs';
    if (v < 1000) return Math.round(v * 10) / 10 + 'ms';
    return (v / 1000).toFixed(2) + 's';
  },
  val(v, max = 64) {
    if (v === null || v === undefined) return '—';
    if (typeof v === 'object') v = JSON.stringify(v);
    const s = String(v);
    return s.length > max ? s.slice(0, max) + '…' : s;
  },
  json(v) { try { return JSON.stringify(v, null, 2); } catch { return String(v); } },
};

/* --------------------------------------------------------------------------
   UI kit
   -------------------------------------------------------------------------- */
OB.ui = {};

OB.ui.toast = function (msg, type = 'success') {
  const host = document.getElementById('toasts');
  const t = OB.el('div', { class: 'toast ' + type },
    OB.icon(type === 'error' ? 'alert' : 'check'), OB.el('span', null, msg));
  host.appendChild(t);
  setTimeout(() => { t.style.opacity = '0'; t.style.transition = 'opacity .3s'; setTimeout(() => t.remove(), 320); }, 3500);
};
OB.toast = OB.ui.toast;

OB.ui.empty = function (title, desc, action) {
  return OB.el('div', { class: 'empty' },
    OB.icon('folder', 26),
    OB.el('div', { class: 'title' }, title),
    desc ? OB.el('div', { class: 'desc' }, desc) : null,
    action || null);
};

OB.ui.badge = (text, cls = '') => OB.el('span', { class: 'badge ' + cls }, text);

OB.ui.btn = function (label, opts = {}) {
  const b = OB.el('button', { class: 'btn ' + (opts.cls || ''), type: opts.type || 'button', onclick: opts.onclick, disabled: opts.disabled }, opts.icon ? OB.icon(opts.icon) : null, label);
  return b;
};

OB.ui.modal = function (opts) {
  const root = document.getElementById('modal-root');
  const close = () => { overlay.remove(); document.removeEventListener('keydown', onKey); window.removeEventListener('hashchange', close); opts.onClose && opts.onClose(); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  // single-modal UX: close anything already open; modals also close on navigation
  OB.clear(root);
  window.addEventListener('hashchange', close);
  const x = OB.el('button', { class: 'btn ghost sm x', onclick: close }, OB.icon('x'));
  const overlay = OB.el('div', { class: 'modal-overlay', onclick: (e) => { if (e.target === overlay) close(); } },
    OB.el('div', { class: 'modal ' + (opts.wide ? 'wide' : '') },
      OB.el('div', { class: 'modal-head' }, OB.el('h3', null, opts.title || ''), x),
      OB.el('div', { class: 'modal-body' }, opts.body),
      opts.footer ? OB.el('div', { class: 'modal-foot' }, opts.footer) : null));
  root.appendChild(overlay);
  document.addEventListener('keydown', onKey);
  return { close, overlay };
};

OB.ui.confirm = function (title, msg, onYes, yesLabel = 'Delete') {
  const body = OB.el('div', null, OB.el('p', { class: 'muted', style: 'margin-top:0' }, msg));
  const { close } = OB.ui.modal({ title, body, footer: [
    OB.ui.btn('Cancel', { onclick: close }),
    OB.ui.btn(yesLabel, { cls: 'danger', onclick: async () => { close(); await onYes(); } }),
  ] });
};

/* Generic data table with actions and pagination state. */
OB.ui.table = function (opts) {
  const wrap = OB.el('div', { class: 'table-wrap' });
  const renderRows = (rows) => {
    OB.clear(wrap);
    if (!rows || rows.length === 0) {
      wrap.style.border = 'none';
      wrap.appendChild(OB.ui.empty(opts.emptyTitle || 'No data yet', opts.emptyDesc || '', opts.emptyAction));
      return;
    }
    wrap.style.border = '';
    const thead = OB.el('thead', null, OB.el('tr', null,
      ...opts.columns.map((c) => OB.el('th', { style: c.width ? 'width:' + c.width : '' }, c.label)),
      opts.actions ? OB.el('th', { style: 'width:90px;text-align:right' }) : null));
    const tbody = OB.el('tbody');
    for (const row of rows) {
      const tr = OB.el('tr', { onclick: opts.onRowClick ? (e) => { if (e.target.closest('button,a')) return; opts.onRowClick(row); } : null,
        style: opts.onRowClick ? 'cursor:pointer' : null },
        ...opts.columns.map((c) => {
          const td = OB.el('td', { class: c.num ? 'num' : '' });
          const cell = c.render ? c.render(row) : OB.fmt.val(row[c.key]);
          if (cell === null || cell === undefined || cell === false || cell === '') {
            td.appendChild(document.createTextNode(''));
          } else if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.appendChild(document.createTextNode(String(cell)));
          }
          return td;
        }));
      if (opts.actions) {
        const cell = OB.el('td');
        cell.appendChild(OB.el('div', { class: 'row-actions' }, opts.actions(row)));
        tr.appendChild(cell);
      }
      tbody.appendChild(tr);
    }
    wrap.appendChild(OB.el('table', { class: 'data' }, thead, tbody));
    if (opts.footer && rows.length > 0) wrap.appendChild(opts.footer(rows));
  };
  renderRows(opts.rows || []);
  return { el: wrap, update: renderRows };
};

OB.ui.pagination = function (page, total, limit, onPage) {
  const pages = Math.max(1, Math.ceil(total / limit));
  return OB.el('div', { class: 'table-foot' },
    OB.el('span', null, total.toLocaleString() + ' rows'),
    OB.el('div', { class: 'pager' },
      OB.ui.btn('‹', { cls: 'sm', disabled: page <= 0, onclick: () => onPage(page - 1) }),
      OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, (page + 1) + ' / ' + pages),
      OB.ui.btn('›', { cls: 'sm', disabled: page >= pages - 1, onclick: () => onPage(page + 1) })));
};

OB.ui.spinner = () => OB.el('div', { class: 'skeleton', style: 'height:10px;width:60%' });

OB.ui.tabs = function (tabs, initial) {
  let active = initial || tabs[0].id;
  const bar = OB.el('div', { class: 'tabs' });
  let body = OB.el('div');
  const render = () => {
    OB.clear(bar);
    for (const t of tabs) {
      bar.appendChild(OB.el('button', { class: 'tab ' + (t.id === active ? 'active' : ''), onclick: () => { active = t.id; render(); } }, t.label));
    }
    const tab = tabs.find((t) => t.id === active);
    OB.clear(body);
    tab.render(body);
  };
  render();
  return { bar, body, set: (id) => { active = id; render(); } };
};

OB.ui.switch = function (checked, onChange) {
  const input = OB.el('input', { type: 'checkbox' });
  input.checked = !!checked;
  input.addEventListener('change', () => onChange && onChange(input.checked));
  return OB.el('label', { class: 'switch' }, input, OB.el('span', { class: 'track' }));
};

OB.ui.copyChip = function (value, label) {
  const chip = OB.el('button', { class: 'copy-chip', title: 'Copy' },
    OB.icon('copy'), OB.el('span', null, label || value));
  chip.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(value); OB.toast('Copied to clipboard'); }
    catch { OB.toast('Copy failed', 'error'); }
  });
  return chip;
};

OB.ui.dropdown = function (label, items) {
  const menu = OB.el('div', { class: 'dropdown-menu', style: 'display:none' });
  for (const it of items) {
    menu.appendChild(OB.el('button', { class: it.danger ? 'danger' : '', onclick: () => { menu.style.display = 'none'; it.onclick(); } },
      it.icon ? OB.icon(it.icon) : null, it.label));
  }
  const btn = OB.ui.btn(label, { icon: 'settings', onclick: () => { menu.style.display = menu.style.display === 'none' ? 'block' : 'none'; } });
  const wrap = OB.el('div', { class: 'dropdown' }, btn, menu);
  document.addEventListener('click', (e) => { if (!wrap.contains(e.target)) menu.style.display = 'none'; });
  return wrap;
};

/* --------------------------------------------------------------------------
   Canvas charts (lightweight, dependency-free)
   -------------------------------------------------------------------------- */
OB.charts = {};

function chartSetup(canvas) {
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.parentElement.getBoundingClientRect();
  const w = Math.max(rect.width, 60), h = Math.max(rect.height, 60);
  canvas.width = w * dpr; canvas.height = h * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  return { ctx, w, h };
}

OB.charts.line = function (canvas, series, opts = {}) {
  const { ctx, w, h } = chartSetup(canvas);
  const pad = { l: 36, r: 10, t: 10, b: 20 };
  ctx.clearRect(0, 0, w, h);
  const all = series.flatMap((s) => s.data);
  if (!all.length) { ctx.fillStyle = '#6e7178'; ctx.font = '11px JetBrains Mono, monospace'; ctx.fillText('no data', pad.l + 10, h / 2); return; }
  const maxY = Math.max(...all, 1) * 1.15;
  const x0 = opts.x0 || 0, x1 = opts.x1 || series[0].data.length || 1;
  const nx = (i) => pad.l + ((i - x0) / Math.max(1, x1 - x0)) * (w - pad.l - pad.r);
  const ny = (v) => h - pad.b - (v / maxY) * (h - pad.t - pad.b);
  // grid
  ctx.strokeStyle = '#2a2a2a'; ctx.lineWidth = 1;
  ctx.fillStyle = '#8a8f98'; ctx.font = '9.5px JetBrains Mono, monospace';
  for (let g = 0; g <= 3; g++) {
    const y = pad.t + (g * (h - pad.t - pad.b)) / 3;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
    ctx.fillText(OB.fmt.num(Math.round(maxY * (1 - g / 3))), 2, y + 3);
  }
  if (opts.labels) {
    ctx.textAlign = 'center';
    const step = Math.max(1, Math.floor(opts.labels.length / 6));
    opts.labels.forEach((lb, i) => {
      if (i % step === 0) ctx.fillText(lb, nx(opts.offset + i), h - 5);
    });
    ctx.textAlign = 'left';
  }
  for (const s of series) {
    if (!s.data.length) continue;
    // area fill
    const grad = ctx.createLinearGradient(0, pad.t, 0, h - pad.b);
    grad.addColorStop(0, s.color + '33'); grad.addColorStop(1, s.color + '00');
    ctx.beginPath();
    ctx.moveTo(nx(s.off || 0), ny(0));
    s.data.forEach((v, i) => ctx.lineTo(nx((s.off || 0) + i), ny(v)));
    ctx.lineTo(nx((s.off || 0) + s.data.length - 1), ny(0));
    ctx.closePath(); ctx.fillStyle = grad; ctx.fill();
    // line
    ctx.beginPath();
    s.data.forEach((v, i) => i === 0 ? ctx.moveTo(nx((s.off || 0) + i), ny(v)) : ctx.lineTo(nx((s.off || 0) + i), ny(v)));
    ctx.strokeStyle = s.color; ctx.lineWidth = 1.8; ctx.stroke();
  }
};

OB.charts.bars = function (canvas, items, opts = {}) {
  const { ctx, w, h } = chartSetup(canvas);
  ctx.clearRect(0, 0, w, h);
  const pad = { l: 36, r: 10, t: 10, b: 22 };
  if (!items.length) { ctx.fillStyle = '#6e7178'; ctx.font = '11px JetBrains Mono, monospace'; ctx.fillText('no data', pad.l + 10, h / 2); return; }
  const max = Math.max(...items.map((i) => i.value), 1) * 1.15;
  const bw = (w - pad.l - pad.r) / items.length;
  ctx.strokeStyle = '#2a2a2a'; ctx.fillStyle = '#8a8f98'; ctx.font = '9.5px JetBrains Mono, monospace';
  for (let g = 0; g <= 3; g++) {
    const y = pad.t + (g * (h - pad.t - pad.b)) / 3;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(w - pad.r, y); ctx.stroke();
    ctx.fillText(OB.fmt.num(Math.round(max * (1 - g / 3))), 2, y + 3);
  }
  items.forEach((item, i) => {
    const bh = (item.value / max) * (h - pad.t - pad.b);
    ctx.fillStyle = item.color || '#3ecf8e';
    const x = pad.l + i * bw + bw * 0.18;
    ctx.beginPath();
    ctx.roundRect(x, h - pad.b - bh, bw * 0.64, Math.max(bh, 1), 3);
    ctx.fill();
    if (bw > 26) {
      ctx.fillStyle = '#8a8f98'; ctx.textAlign = 'center'; ctx.font = '9px JetBrains Mono, monospace';
      ctx.fillText(OB.fmt.val(item.label, 8), x + bw * 0.32, h - 8);
      ctx.textAlign = 'left';
    }
  });
};

/* --------------------------------------------------------------------------
   Realtime WebSocket client with auto-reconnect
   -------------------------------------------------------------------------- */
OB.realtime = {
  ws: null, handlers: {}, connected: false, wantClose: false, retry: 0,
  connect() {
    if (this.ws && (this.ws.readyState === 0 || this.ws.readyState === 1)) return;
    this.wantClose = false;
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const token = OB.store.get('token');
    const url = proto + '://' + location.host + '/api/realtime' + (token ? '?token=' + encodeURIComponent(token) : '');
    try { this.ws = new WebSocket(url); } catch { return; }
    this.ws.onopen = () => {
      this.connected = true; this.retry = 0;
      for (const ch of Object.keys(this.handlers)) this.send({ type: 'subscribe', channel: ch });
    };
    this.ws.onmessage = (e) => {
      let msg; try { msg = JSON.parse(e.data); } catch { return; }
      if (msg.type === 'event' && this.handlers[msg.channel]) {
        for (const cb of this.handlers[msg.channel]) { try { cb(msg); } catch (err) { console.error(err); } }
      }
    };
    this.ws.onclose = () => {
      this.connected = false;
      if (!this.wantClose) {
        const wait = Math.min(1000 * Math.pow(2, this.retry++), 15000);
        setTimeout(() => this.connect(), wait);
      }
    };
  },
  send(obj) { if (this.ws && this.ws.readyState === 1) this.ws.send(JSON.stringify(obj)); },
  subscribe(channel, cb) {
    (this.handlers[channel] = this.handlers[channel] || []).push(cb);
    this.connect();
    this.send({ type: 'subscribe', channel });
    return () => {
      this.handlers[channel] = (this.handlers[channel] || []).filter((f) => f !== cb);
      if (!this.handlers[channel].length) { delete this.handlers[channel]; this.send({ type: 'unsubscribe', channel }); }
    };
  },
  close() { this.wantClose = true; if (this.ws) this.ws.close(); },
};

/* --------------------------------------------------------------------------
   Async page helper: load data with loading state
   -------------------------------------------------------------------------- */
OB.load = async function (container, fn) {
  const skel = OB.el('div', { style: 'display:flex;flex-direction:column;gap:10px;padding:4px' },
    OB.ui.spinner(), OB.ui.spinner(), OB.ui.spinner());
  OB.clear(container);
  container.appendChild(skel);
  try { OB.clear(container); return await fn(); }
  catch (e) { OB.clear(container); container.appendChild(OB.ui.empty('Could not load data', e.message)); throw e; }
};
