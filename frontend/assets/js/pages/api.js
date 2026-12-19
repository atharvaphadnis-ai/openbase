/* API pages: REST playground, documentation browser, project keys, request logs. */
'use strict';

/* ============================ REST PLAYGROUND ============================ */
OB.addRoute('/api/rest', async function (root) {
  const tables = (await OB.api('GET', '/api/tables')).tables.filter((t) => !t.internal);
  const method = OB.el('select', null, ...['GET', 'POST', 'PATCH', 'DELETE'].map((m) => OB.el('option', { value: m }, m)));
  const path = OB.el('input', { type: 'text', value: tables.length ? '/api/data/' + tables[0].name : '/api/data/', placeholder: '/api/data/<table>' });
  const body = OB.el('textarea', { placeholder: '{"name": "value"}' });
  const result = OB.el('div', { class: 'code-block', style: 'min-height:120px' }, 'Response appears here…');
  const statusOut = OB.el('span', { class: 'label' }, '');
  root.appendChild(OB.el('div', { class: 'page-head' },
    OB.el('h1', null, 'REST API'),
    OB.el('span', { class: 'sub' }, 'test the generated endpoints with your session token'),
    OB.el('div', { class: 'page-actions' }, OB.ui.btn('Send request', { cls: 'primary', icon: 'send', onclick: send }))));
  root.appendChild(OB.el('div', { class: 'split' },
    OB.el('div', { class: 'card' },
      OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field', style: 'grid-template-columns:auto' }, OB.el('label', null, 'Method'), method),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Path'), path),
        OB.el('div', { class: 'field full' }, OB.el('label', null, 'Body (POST/PATCH)'), body),
        OB.el('div', { class: 'full', style: 'display:flex;gap:8px' },
          ...['?select=', '?limit=10', '?order=id.desc'].map((suffix) =>
            OB.ui.btn('add ' + suffix, { cls: 'sm ghost', onclick: () => { path.value += suffix; } }))))),
    OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Response'), statusOut),
      result)));
  // populate table suggestions
  const suggestions = OB.el('div', { class: 'folder-grid', style: 'margin-top:10px' });
  for (const t of tables.slice(0, 12)) {
    suggestions.appendChild(OB.el('button', { class: 'folder-chip', onclick: () => { path.value = '/api/data/' + t.name; } }, t.name));
  }
  root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
    OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Your tables'), OB.el('span', { class: 'sub' }, 'click to load the endpoint'))),
  );
  root.lastChild.appendChild(suggestions);

  async function send() {
    try {
      let payload;
      if (body.value.trim()) { payload = JSON.parse(body.value); }
      const data = await OB.api(method.value, path.value, payload);
      statusOut.textContent = '200 OK';
      statusOut.style.color = 'var(--accent)';
      OB.clear(result);
      result.appendChild(document.createTextNode(OB.fmt.json(data)));
    } catch (e) {
      statusOut.textContent = e.status + ' ' + (e.code || '');
      statusOut.style.color = e.status >= 500 ? 'var(--danger)' : 'var(--warning)';
      OB.clear(result);
      result.appendChild(document.createTextNode(OB.fmt.json(e.body || { error: e.message })));
    }
  }
});

/* ============================ DOCUMENTATION ============================ */
OB.addRoute('/api/docs', async function (root) {
  await OB.load(root, async () => {
    const spec = await OB.api('GET', '/api/openapi.json');
    const groups = {};
    for (const [p, methods] of Object.entries(spec.paths || {})) {
      for (const [m, def] of Object.entries(methods)) {
        const tags = def.tags || ['other'];
        for (const tag of tags) {
          (groups[tag] = groups[tag] || []).push({ path: p, method: m.toUpperCase(), def });
        }
      }
    }
    const search = OB.el('input', { type: 'search', placeholder: 'Filter endpoints…' });
    const listBox = OB.el('div');
    const render = () => {
      OB.clear(listBox);
      const q = search.value.toLowerCase();
      for (const tag of Object.keys(groups).sort()) {
        const items = groups[tag].filter((e) => !q || e.path.toLowerCase().includes(q) || e.def.summary.toLowerCase().includes(q));
        if (!items.length) continue;
        const card = OB.el('div', { class: 'card', style: 'padding:6px;margin-bottom:16px' },
          OB.el('div', { class: 'card-head', style: 'padding:8px 12px;margin:0' }, OB.el('h2', null, tag.toUpperCase()), OB.ui.badge(items.length + ' endpoints', '')));
        for (const e of items) {
          card.appendChild(OB.el('div', { class: 'endpoint-row', style: 'cursor:pointer', onclick: () => tryIt(e) },
            OB.el('span', { class: 'method-chip ' + e.method.toLowerCase() }, e.method),
            OB.el('span', { class: 'mono', style: 'font-size:11.5px' }, e.path),
            OB.el('span', { class: 'muted', style: 'font-size:11.5px' }, e.def.summary || '')));
        }
        listBox.appendChild(card);
      }
    };
    search.addEventListener('input', render);

    function tryIt(e) {
      const res = OB.el('div', { class: 'code-block', style: 'min-height:80px' }, 'Sending…');
      const modal = OB.ui.modal({ title: e.method + ' ' + e.path, wide: true, body: OB.el('div', null,
        OB.el('div', { class: 'muted', style: 'font-size:12px;margin-bottom:10px' }, e.def.summary || ''),
        e.def.parameters ? OB.el('div', { class: 'label', style: 'margin-bottom:6px' }, 'parameters: ' + e.def.parameters.map((p) => p.name).join(', ')) : null,
        e.def.requestBody ? OB.el('div', { class: 'label', style: 'margin:8px 0 6px' }, 'try with a JSON body') : null,
        e.def.requestBody ? OB.el('textarea', { value: '{\n  \n}' }) : null,
        OB.el('div', { style: 'height:12px' }), res,
        OB.el('div', { style: 'display:flex;justify-content:flex-end;margin-top:10px' },
          OB.ui.btn('Send', { cls: 'primary', icon: 'send', onclick: async (ev) => {
            const ta = modal.overlay.querySelector('textarea');
            let payload;
            if (ta && ta.value.trim()) { try { payload = JSON.parse(ta.value); } catch { return OB.toast('Invalid JSON body', 'error'); } }
            try {
              const data = await OB.api(e.method, e.path, payload);
              OB.clear(res); res.appendChild(document.createTextNode(OB.fmt.json(data)));
            } catch (err2) { OB.clear(res); res.appendChild(document.createTextNode(OB.fmt.json(err2.body || { error: err2.message }))); }
          } }))), footer: null });
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'API Documentation'),
      OB.el('span', { class: 'sub' }, 'auto-generated from your live schema (OpenAPI 3.0)'),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:180px' }, OB.icon('search'), search),
        OB.ui.btn('OpenAPI JSON', { icon: 'external', onclick: () => window.open('/api/openapi.json', '_blank') }))));
    render();
    root.appendChild(listBox);
    root.appendChild(OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Authentication')),
      OB.el('div', { class: 'code-block' },
        '# User access token (from /api/auth/login):\n' +
        'curl -H "Authorization: Bearer <access_token>" http://localhost:8080/api/data/<table>\n\n' +
        '# API key (from Authentication → API Keys):\n' +
        'curl -H "apikey: obk_…" http://localhost:8080/api/data/<table>\n\n' +
        '# Device token (IoT):\n' +
        'curl -H "Authorization: Bearer obd_…" \\\n' +
        '  -H "Content-Type: application/json" \\\n' +
        '  -d \'{"temperature": 22.5}\' http://localhost:8080/api/iot/telemetry')));
  });
});

/* ============================ PROJECT KEYS ============================ */
OB.addRoute('/api/keys', async function (root) {
  await OB.load(root, async () => {
    const keys = (await OB.api('GET', '/api/admin/keys')).keys || [];
    const anon = keys.find((k) => k.role === 'anonymous');
    const others = keys.filter((k) => k.role !== 'anonymous');
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Project Keys'),
      OB.el('span', { class: 'sub' }, 'client identification for the generated API'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Manage keys', { icon: 'key', onclick: () => OB.nav('/auth/keys') }))));
    root.appendChild(OB.el('div', { class: 'split' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'anon (public)'), OB.ui.badge('safe for browsers', 'green')),
        OB.el('p', { class: 'muted', style: 'font-size:12px' }, 'Identifies public clients. Data access is still governed by policies.'),
        OB.el('div', { class: 'code-block' }, 'apikey: <shown on the API Keys page>\n' + (anon ? '# prefix: ' + anon.key_prefix + '…' : '# no anon key yet — create one on the API Keys page'))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'service (server-side)'), OB.ui.badge('secret', 'red')),
        OB.el('p', { class: 'muted', style: 'font-size:12px' }, 'Bypasses row-level policies. Created during setup and shown once; regenerate from the API Keys page if lost.'),
        OB.el('div', { class: 'code-block' }, '# Keep this on your server only.\n# It was displayed once during first-run setup.'))));
    root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'All keys')),
      OB.ui.table({
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'role', label: 'Role', render: (k) => OB.ui.badge(k.role, k.role === 'service' ? 'red' : k.role === 'anonymous' ? '' : 'green') },
          { key: 'key_prefix', label: 'Prefix', render: (k) => OB.el('span', { class: 'mono muted' }, k.key_prefix + '…') },
          { key: 'last_used', label: 'Last used', render: (k) => OB.el('span', { class: 'muted' }, OB.fmt.ago(k.last_used)) },
          { key: 'disabled', label: 'Status', render: (k) => k.disabled ? OB.ui.badge('disabled', 'red') : OB.ui.badge('active', 'green') },
        ],
        rows: others,
        emptyTitle: 'No additional keys',
      }).el));
  });
});

/* ============================ REQUEST LOGS ============================ */
OB.addRoute('/api/logs', async function (root) {
  await OB.load(root, async () => {
    const logs = (await OB.api('GET', '/api/admin/request-logs?limit=200')).logs || [];
    const search = OB.el('input', { type: 'search', placeholder: 'Filter path…' });
    const render = () => {
      const q = search.value.toLowerCase();
      const rows = logs.filter((l) => !q || l.path.includes(q) || String(l.status).includes(q) || (l.user || '').includes(q));
      OB.clear(tableBox);
      tableBox.appendChild(OB.ui.table({
        columns: [
          { key: 'ts', label: 'Time', render: (l) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, l.ts.slice(11, 19)) },
          { key: 'method', label: 'Method', render: (l) => OB.el('span', { class: 'method-chip ' + l.method.toLowerCase(), style: 'min-width:44px' }, l.method) },
          { key: 'path', label: 'Path', render: (l) => OB.el('span', { class: 'mono ellipsis', style: 'font-size:11.5px;max-width:420px;display:inline-block' }, l.path) },
          { key: 'status', label: 'Status', render: (l) => OB.ui.badge(l.status, l.status < 400 ? 'green' : l.status < 500 ? 'amber' : 'red') },
          { key: 'duration_ms', label: 'Duration', num: true, render: (l) => OB.el('span', { class: 'muted' }, OB.fmt.ms(l.duration_ms)) },
          { key: 'user', label: 'Caller', render: (l) => OB.el('span', { class: 'muted' }, OB.fmt.val(l.user, 24)) },
          { key: 'ip', label: 'IP', render: (l) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, l.ip || '') },
        ],
        rows, emptyTitle: 'No API requests logged yet',
      }).el);
    };
    const tableBox = OB.el('div');
    search.addEventListener('input', render);
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Request Logs'),
      OB.el('span', { class: 'sub' }, logs.length + ' recent request(s)'),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:170px' }, OB.icon('search'), search),
        OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => OB.renderRoute() }))));
    render();
    root.appendChild(tableBox);
  });
});
