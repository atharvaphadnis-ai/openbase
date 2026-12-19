/* Database pages: Tables (browser + editor), SQL Editor, Relationships, Migrations, Backups. */
'use strict';

/* ============================ TABLES LIST ============================ */
OB.addRoute('/database/tables', async function (root) {
  await OB.load(root, async () => {
    const tables = (await OB.api('GET', '/api/tables')).tables || [];
    const tbl = OB.ui.table({
      columns: [
        { key: 'name', label: 'Table', render: (r) => OB.el('a', { href: '#/database/tables/' + r.name }, OB.el('b', null, r.name)) },
        { key: 'columns', label: 'Columns', render: (r) => OB.el('span', { class: 'muted mono' }, r.columns + (r.columns > 0 ? '' : '')) },
        { key: 'row_count', label: 'Rows', num: true, render: (r) => OB.el('span', { class: 'muted' }, r.row_count.toLocaleString()) },
        { key: 'size_bytes', label: 'Size', num: true, render: (r) => OB.el('span', { class: 'muted' }, r.size_bytes ? OB.fmt.bytes(r.size_bytes) : '—') },
        { key: 'policies', label: 'Policies', num: true, render: (r) => r.policies > 0 ? OB.ui.badge(r.policies, 'green') : OB.el('span', { class: 'faint' }, 'none') },
        { key: 'rest_enabled', label: 'REST', render: (r) => r.internal ? OB.ui.badge('system', '') : (r.rest_enabled ? OB.ui.badge('active', 'green') : OB.ui.badge('off', '')) },
      ],
      rows: tables,
      actions: (r) => r.internal ? [] : [
        OB.ui.btn('', { cls: 'ghost sm', icon: 'edit', title: 'Browse', onclick: () => OB.nav('/database/tables/' + r.name) }),
        OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Drop table ' + r.name + '?', 'This permanently deletes the table, its rows and its policies.', async () => {
          try { await OB.api('DELETE', '/api/tables/' + r.name); OB.toast('Table dropped'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        }) }),
      ],
      onRowClick: (r) => OB.nav('/database/tables/' + r.name),
      emptyTitle: 'No tables yet',
      emptyDesc: 'Create your first table — a REST API is generated automatically.',
      emptyAction: null,
    });
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Tables'),
      OB.el('span', { class: 'sub' }, tables.filter((t) => !t.internal).length + ' user tables'),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Import', { icon: 'upload', onclick: () => importModal() }),
        OB.ui.btn('Create table', { cls: 'primary', icon: 'plus', onclick: () => createTableModal() }))));
    root.appendChild(tbl.el);
  });
});

function createTableModal() {
  const name = OB.el('input', { type: 'text', placeholder: 'sensors' });
  const pubRead = OB.el('input', { type: 'checkbox' });
  const desc = OB.el('input', { type: 'text', placeholder: 'optional description' });
  const colRows = [];
  const colsWrap = OB.el('div', { class: 'detail-list' });
  const addCol = (c = {}) => {
    const nameI = OB.el('input', { type: 'text', placeholder: 'column', value: c.name || '' });
    const typeS = OB.el('select', null, ...['INTEGER', 'TEXT', 'REAL', 'BLOB', 'BOOLEAN', 'DATETIME', 'JSON'].map((t) =>
      OB.el('option', { value: t, selected: (c.type || 'TEXT') === t }, t)));
    const nullC = OB.el('input', { type: 'checkbox' }); nullC.checked = c.nullable !== false;
    const pkC = OB.el('input', { type: 'checkbox' }); pkC.checked = !!c.pk;
    const aiC = OB.el('input', { type: 'checkbox' }); aiC.checked = !!c.auto;
    const uqC = OB.el('input', { type: 'checkbox' }); uqC.checked = !!c.unique;
    const defI = OB.el('input', { type: 'text', placeholder: 'default', value: c.default || '' });
    const row = { nameI, typeS, nullC, pkC, aiC, uqC, defI, el: OB.el('div', { class: 'row' },
      OB.el('div', { class: 'k', style: 'width:auto;flex:1' }, nameI),
      OB.el('div', { class: 'k', style: 'width:auto' }, typeS),
      OB.el('label', { class: 'checkbox', style: 'width:auto' }, pkC, 'PK'),
      OB.el('label', { class: 'checkbox', style: 'width:auto' }, aiC, 'AI'),
      OB.el('label', { class: 'checkbox', style: 'width:auto' }, nullC, 'null'),
      OB.el('label', { class: 'checkbox', style: 'width:auto' }, uqC, 'uniq'),
      OB.el('div', { class: 'k', style: 'width:auto;width:110px' }, defI),
      OB.ui.btn('', { cls: 'ghost sm', icon: 'x', onclick: () => { row.el.remove(); colRows.splice(colRows.indexOf(row), 1); } })) };
    colRows.push(row);
    colsWrap.appendChild(row.el);
  };
  addCol({ name: 'id', type: 'INTEGER', pk: true, auto: true });
  addCol({ name: 'name', type: 'TEXT', nullable: false });
  const err = OB.el('div', { class: 'callout red', style: 'display:none' });
  const create = OB.ui.btn('Create table', { cls: 'primary', icon: 'check', onclick: async () => {
    err.style.display = 'none';
    const columns = colRows.map((r) => ({
      name: r.nameI.value.trim(), type: r.typeS.value,
      primary_key: r.pkC.checked, auto_increment: r.aiC.checked,
      nullable: r.nullC.checked, unique: r.uqC.checked,
      default: r.defI.value === '' ? null : r.defI.value,
    })).filter((c) => c.name);
    try {
      await OB.api('POST', '/api/tables', { name: name.value.trim(), columns, description: desc.value, public_read: pubRead.checked });
      OB.toast('Table created — REST endpoints are live');
      modal.close(); OB.renderRoute();
    } catch (e) { err.style.display = 'flex'; OB.clear(err); err.append(OB.icon('alert'), OB.el('span', null, e.message)); }
  } });
  const modal = OB.ui.modal({
    title: 'Create table', wide: true,
    body: OB.el('div', { class: 'form-grid' },
      err,
      OB.el('div', { class: 'field' }, OB.el('label', null, 'Table name'), name),
      OB.el('div', { class: 'field' }, OB.el('label', null, 'Description'), desc),
      OB.el('label', { class: 'checkbox full' }, pubRead, 'Generate a public read policy (anonymous + authenticated can read via REST)'),
      OB.el('div', { class: 'full field' }, OB.el('label', null, 'Columns'),
        colsWrap,
        OB.ui.btn('Add column', { cls: 'sm', icon: 'plus', onclick: () => addCol() }))),
    footer: [create],
  });
}

function importModal() {
  const table = OB.el('input', { type: 'text', placeholder: 'existing table name' });
  const file = OB.el('input', { type: 'file', accept: '.csv,.json' });
  const format = OB.el('select', null, OB.el('option', { value: '' }, 'detect from file'), OB.el('option', { value: 'csv' }, 'CSV'), OB.el('option', { value: 'json' }, 'JSON'));
  const go = OB.ui.btn('Import', { cls: 'primary', icon: 'upload', onclick: async () => {
    if (!table.value.trim() || !file.files[0]) return OB.toast('Table and file are required', 'error');
    const text = await file.files[0].text();
    const fmt = format.value || (file.files[0].name.endsWith('.json') ? 'json' : 'csv');
    try {
      const res = await OB.api('POST', '/api/admin/tables/' + table.value.trim() + '/import?format=' + fmt, { format: fmt, data: text });
      OB.toast('Imported ' + res.inserted + ' rows'); modal.close(); OB.renderRoute();
    } catch (e) { OB.toast(e.message, 'error'); }
  } });
  const modal = OB.ui.modal({ title: 'Import data', body: OB.el('div', { class: 'form-grid' },
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Target table'), table),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'File'), file),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Format'), format)) , footer: [go] });
}

/* ============================ TABLE EDITOR ============================ */
OB.addRoute('/database/tables/:table', async function (root, params) {
  const tableName = params.table;
  await OB.load(root, async () => {
    const info = await OB.api('GET', '/api/tables/' + tableName);
    let page = 0, limit = 25, sortCol = null, sortDir = 'asc';
    const tableBox = OB.el('div');

    const renderRows = async () => {
      let qs = '?limit=' + limit + '&offset=' + (page * limit) + '&count=exact';
      if (sortCol) qs += '&order=' + sortCol + '.' + sortDir;
      const data = await OB.api('GET', '/api/admin/tables/' + tableName + '/rows' + qs);
      const total = data.total || 0;
      const columns = info.columns;
      OB.clear(tableBox);
      const pk = (columns.find((c) => c.pk) || columns.find((c) => c.name === 'id') || {}).name;
      const rowsTable = OB.ui.table({
        columns: columns.map((c) => ({
          key: c.name, label: c.name + (c.pk ? ' 🔑' : ''),
          render: (r) => OB.el('span', { class: 'muted', title: OB.fmt.val(r[c.name], 300), onclick: () => {
            sortCol = c.name; sortDir = sortDir === 'asc' ? 'desc' : 'asc'; renderRows();
          } }, OB.fmt.val(r[c.name])),
        })),
        rows: data.records,
        actions: (r) => [
          OB.ui.btn('', { cls: 'ghost sm', icon: 'edit', onclick: () => rowModal(columns, r, pk) }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete row?', 'This deletes ' + OB.fmt.val(r[pk]) + ' from ' + tableName + '.', async () => {
            try { await OB.api('DELETE', '/api/admin/tables/' + tableName + '/rows/' + r[pk]); OB.toast('Row deleted'); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }),
        ],
        footer: () => OB.ui.pagination(page, total, limit, (p) => { page = p; renderRows(); }),
        emptyTitle: 'No rows', emptyDesc: 'Insert your first record.',
      });
      tableBox.appendChild(rowsTable.el);
    };

    // schema card
    const schemaTable = OB.ui.table({
      columns: [
        { key: 'name', label: 'Column', render: (c) => OB.el('span', { class: 'mono' }, c.name) },
        { key: 'type', label: 'Type', render: (c) => OB.ui.badge(c.type || 'any', '') },
        { key: 'not_null', label: 'Nullable', render: (c) => c.not_null ? OB.ui.badge('no', 'amber') : OB.el('span', { class: 'muted' }, 'yes') },
        { key: 'pk', label: 'Key', render: (c) => c.pk ? OB.ui.badge('PK', 'green') : (c.unique ? OB.ui.badge('UQ', 'blue') : '') },
        { key: 'dflt_value', label: 'Default', render: (c) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, c.dflt_value === null ? '—' : OB.fmt.val(c.dflt_value)) },
      ],
      rows: info.columns,
    });

    // policies + endpoints cards
    const polList = OB.el('div', { class: 'grid cols-2' });
    for (const p of info.policies || []) {
      polList.appendChild(OB.el('div', { class: 'card', style: 'padding:10px 12px' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:8px' },
          OB.ui.badge(p.action, 'blue'), OB.el('b', null, p.name)),
        OB.el('div', { class: 'muted', style: 'font-size:11.5px' },
          'roles: ' + (typeof p.allow_roles === 'string' ? p.allow_roles : (p.allow_roles || []).join(', ')),
          p.condition ? ' · condition: ' + OB.fmt.val(typeof p.condition === 'string' ? p.condition : OB.fmt.json(p.condition), 60) : ' · full access')));
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, tableName),
      OB.ui.badge(info.row_count.toLocaleString() + ' rows', ''),
      info.rest_enabled ? OB.ui.badge('REST active', 'green') : OB.ui.badge('REST off', 'amber'),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Export CSV', { icon: 'download', onclick: () => window.open('/api/admin/tables/' + tableName + '/export?format=csv', '_blank') }),
        OB.ui.btn('Export JSON', { icon: 'download', onclick: () => window.open('/api/admin/tables/' + tableName + '/export?format=json', '_blank') }),
        OB.ui.btn('Policies', { icon: 'shield', onclick: () => OB.nav('/auth/policies') }),
        OB.ui.btn('Insert row', { cls: 'primary', icon: 'plus', onclick: () => rowModal(info.columns, null, null) }))));

    // endpoints strip
    if (info.endpoints && info.endpoints.length) {
      root.appendChild(OB.el('div', { class: 'card', style: 'padding:6px' },
        info.endpoints.map((e) => OB.el('div', { class: 'endpoint-row' },
          OB.el('span', { class: 'method-chip ' + e.method.toLowerCase() }, e.method),
          OB.el('span', { class: 'mono', style: 'font-size:11.5px' }, e.path),
          OB.el('span', { class: 'muted', style: 'font-size:11.5px' }, e.desc)))));
    }

    const tabs = OB.ui.tabs([
      { id: 'data', label: 'Data', render: (body) => { body.appendChild(tableBox); renderRows(); } },
      { id: 'schema', label: 'Schema', render: (body) => {
        body.appendChild(schemaTable.el);
        body.appendChild(OB.el('div', { class: 'card', style: 'margin-top:14px' },
          OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Add column'), OB.el('span', { class: 'sub' }, 'ALTER TABLE ADD COLUMN')),
          (() => {
            const cn = OB.el('input', { type: 'text', placeholder: 'column_name' });
            const ct = OB.el('select', null, ...['INTEGER', 'TEXT', 'REAL', 'BOOLEAN', 'DATETIME', 'BLOB'].map((t) => OB.el('option', { value: t }, t)));
            const nullable = OB.el('input', { type: 'checkbox' }); nullable.checked = true;
            const def = OB.el('input', { type: 'text', placeholder: 'default value (required when not nullable)' });
            return OB.el('div', { class: 'form-grid' },
              OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), cn),
              OB.el('div', { class: 'field' }, OB.el('label', null, 'Type'), ct),
              OB.el('label', { class: 'checkbox' }, nullable, 'Nullable'),
              OB.el('div', { class: 'field' }, OB.el('label', null, 'Default'), def),
              OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' },
                OB.ui.btn('Add column', { cls: 'primary', icon: 'plus', onclick: async () => {
                  try {
                    await OB.api('POST', '/api/tables/' + tableName + '/columns', { name: cn.value, type: ct.value, nullable: nullable.checked, default: def.value || null });
                    OB.toast('Column added'); OB.renderRoute();
                  } catch (e) { OB.toast(e.message, 'error'); }
                } })));
          })()));
      } },
      { id: 'policies', label: 'Policies', render: (body) => {
        if (!info.policies || !info.policies.length) {
          body.appendChild(OB.ui.empty('No policies', 'Access to this table via the public data API is denied for non-admin roles until you add a policy.', OB.ui.btn('Add policy', { cls: 'primary', icon: 'plus', onclick: () => OB.nav('/auth/policies') })));
          return;
        }
        body.appendChild(polList);
        body.appendChild(OB.el('div', { style: 'margin-top:12px' }, OB.ui.btn('Manage policies', { icon: 'shield', onclick: () => OB.nav('/auth/policies') })));
      } },
      { id: 'indexes', label: 'Indexes', render: (body) => {
        if (!info.indexes || !info.indexes.length) { body.appendChild(OB.ui.empty('No secondary indexes', 'Create them with CREATE INDEX in the SQL editor.')); return; }
        body.appendChild(OB.ui.table({
          columns: [
            { key: 'name', label: 'Index', render: (i) => OB.el('span', { class: 'mono' }, i.name) },
            { key: 'column', label: 'Column', render: (i) => OB.el('span', { class: 'mono' }, i.column) },
            { key: 'unique', label: 'Unique', render: (i) => i.unique ? OB.ui.badge('UQ', 'blue') : '' },
            { key: 'origin', label: 'Origin', render: (i) => OB.ui.badge(i.origin, '') },
          ],
          rows: info.indexes,
        }).el);
      } },
    ]);
    root.appendChild(OB.el('div', null, tabs.bar, tabs.body));
  });

  function rowModal(columns, row, pk) {
    const fields = columns.map((c) => {
      const val = row ? row[c.name] : null;
      let input;
      if (c.type && c.type.includes('INT')) input = OB.el('input', { type: 'number', step: '1', value: val === null ? '' : val });
      else if (c.type && (c.type.includes('REAL') || c.type.includes('FLOA') || c.type.includes('DOUB'))) input = OB.el('input', { type: 'number', step: 'any', value: val === null ? '' : val });
      else if (c.pk && c.auto_increment) input = OB.el('input', { type: 'text', placeholder: 'auto', disabled: c.pk && c.auto_increment, value: val === null ? '' : val });
      else input = OB.el('input', { type: 'text', value: val === null ? '' : val });
      return { c, input };
    });
    const body = OB.el('div', { class: 'form-grid' }, fields.map((f) =>
      OB.el('div', { class: 'field' },
        OB.el('label', null, f.c.name + ' ', OB.el('span', { class: 'faint' }, f.c.type || '')),
        f.input,
        f.c.not_null && !f.c.dflt_value ? OB.el('div', { class: 'hint' }, 'required') : null)));
    const save = OB.ui.btn(row ? 'Save changes' : 'Insert', { cls: 'primary', icon: 'check', onclick: async () => {
      const payload = {};
      for (const f of fields) {
        const v = f.input.value;
        if (v === '') { if (row && row[f.c.name] !== null) payload[f.c.name] = null; continue; }
        if (f.c.type && (f.c.type.includes('INT'))) payload[f.c.name] = parseInt(v, 10);
        else if (f.c.type && (f.c.type.includes('REAL') || f.c.type.includes('FLOA') || f.c.type.includes('DOUB'))) payload[f.c.name] = parseFloat(v);
        else payload[f.c.name] = v;
      }
      try {
        if (row) await OB.api('PATCH', '/api/admin/tables/' + tableName + '/rows/' + row[pk], payload);
        else await OB.api('POST', '/api/admin/tables/' + tableName + '/rows', payload);
        OB.toast(row ? 'Row updated' : 'Row inserted');
        modal.close(); OB.renderRoute();
      } catch (e) { OB.toast(e.message, 'error'); }
    } });
    const modal = OB.ui.modal({ title: (row ? 'Edit row — ' : 'Insert row — ') + tableName, wide: true, body, footer: [save] });
  }
});

/* ============================ SQL EDITOR ============================ */
OB.addRoute('/database/sql', async function (root) {
  OB.clear(root);
  root.appendChild(OB.el('div', { class: 'page-head' },
    OB.el('h1', null, 'SQL Editor'),
    OB.el('span', { class: 'sub' }, 'run DDL and queries — new tables appear in the explorer and get REST endpoints'),
    OB.el('div', { class: 'page-actions', id: 'sql-actions' })));
  const resultsBox = OB.el('div', { class: 'sql-results' });
  const editorFrame = OB.el('div', { class: 'sql-editor-frame' });
  root.appendChild(OB.el('div', { class: 'sql-layout' },
    editorFrame, resultsBox));

  let editor = null; // monaco editor or null
  const getText = () => editor ? editor.getValue() : fallback.value;
  const setText = (t) => { if (editor) editor.setValue(t); else fallback.value = t; };
  const fallback = OB.el('textarea', { spellcheck: 'false', placeholder: '-- Monaco failed to load; using plain editor.\nCREATE TABLE sensors (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  name TEXT NOT NULL,\n  device_key TEXT UNIQUE NOT NULL,\n  status TEXT DEFAULT \'offline\',\n  created_at DATETIME DEFAULT CURRENT_TIMESTAMP\n);' });

  const historyBox = OB.el('div');
  const historyCard = OB.el('div', { class: 'card', style: 'margin-top:14px' },
    OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Query history'), OB.el('div', { class: 'actions' }, OB.ui.btn('Clear', { cls: 'sm ghost', onclick: async () => { /* history is kept server-side */ } }))),
    historyBox);

  const runBtn = OB.ui.btn('Run', { cls: 'primary', icon: 'play', onclick: () => runSQL() });
  const runSelBtn = OB.ui.btn('Run selection', { icon: 'play', onclick: () => runSQL(true) });
  const clearBtn = OB.ui.btn('Clear', { icon: 'x', onclick: () => setText('') });
  const saveBtn = OB.ui.btn('Save', { icon: 'star', onclick: () => saveQuery(getText()) });
  const actions = document.getElementById('sql-actions');
  actions.append(runBtn, runSelBtn, clearBtn, saveBtn);

  async function runSQL(selectionOnly) {
    let sql = getText();
    if (selectionOnly && editor) { const sel = editor.getModel().getValueInRange(editor.getSelection()); if (sel.trim()) sql = sel; }
    if (!sql.trim()) return;
    runBtn.classList.add('loading');
    try {
      const res = await OB.api('POST', '/api/sql', { sql });
      OB.clear(resultsBox);
      resultsBox.appendChild(OB.el('div', { class: 'callout green', style: 'margin-bottom:12px' },
        OB.icon('check'), OB.el('span', null, res.statements + ' statement(s) executed in ' + OB.fmt.ms(res.duration_ms))));
      for (const r of res.results) {
        resultsBox.appendChild(OB.el('div', { class: 'card', style: 'padding:0;overflow:hidden' },
          OB.el('div', { style: 'padding:8px 12px;border-bottom:1px solid var(--border);display:flex;gap:10px;align-items:center' },
            OB.el('span', { class: 'label' }, OB.fmt.ms(r.duration_ms)),
            OB.el('span', { class: 'muted mono ellipsis', style: 'font-size:11px;flex:1' }, r.sql.slice(0, 140)),
            r.rows && r.rows.length ? OB.ui.badge(r.rows.length + ' rows', 'green') : OB.ui.badge(r.rows_affected + ' affected', '')),
          r.rows && r.rows.length ? resultsTable(r) : null));
      }
      loadHistory();
    } catch (e) {
      OB.clear(resultsBox);
      resultsBox.appendChild(OB.el('div', { class: 'callout red' }, OB.icon('alert'), OB.el('span', null, e.message)));
      loadHistory();
    } finally { runBtn.classList.remove('loading'); }
  }

  function resultsTable(r) {
    const cols = r.columns || Object.keys(r.rows[0] || {});
    return OB.el('div', { class: 'table-wrap', style: 'border:none;border-radius:0;max-height:360px' },
      OB.el('table', { class: 'data' },
        OB.el('thead', null, OB.el('tr', null, ...cols.map((c) => OB.el('th', null, c)))),
        OB.el('tbody', null, ...r.rows.slice(0, 500).map((row) =>
          OB.el('tr', null, ...cols.map((c) => OB.el('td', { class: 'num', style: 'max-width:280px;overflow:hidden;text-overflow:ellipsis' }, OB.fmt.val(row[c]))))))));
  }

  function saveQuery(sql) {
    if (!sql.trim()) return;
    const name = OB.el('input', { type: 'text', placeholder: 'query name' });
    const modal = OB.ui.modal({ title: 'Save query', body: OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
      footer: [OB.ui.btn('Save', { cls: 'primary', icon: 'star', onclick: async () => {
        try { await OB.api('POST', '/api/sql/saved', { name: name.value || 'query', sql }); OB.toast('Saved'); modal.close(); } catch (e) { OB.toast(e.message, 'error'); }
      } })] });
  }

  async function loadHistory() {
    const h = await OB.api('GET', '/api/sql/history?limit=12');
    const saved = await OB.api('GET', '/api/sql/saved');
    OB.clear(historyBox);
    if (saved.queries && saved.queries.length) {
      historyBox.appendChild(OB.el('div', { class: 'label', style: 'margin:4px 0 6px' }, 'saved queries'));
      for (const q of saved.queries) {
        historyBox.appendChild(OB.el('div', { class: 'feed-item' },
          OB.el('div', { class: 'dot' }),
          OB.el('b', { style: 'cursor:pointer', onclick: () => setText(q.sql) }, q.name),
          OB.el('span', { class: 'when' }, OB.ui.btn('', { cls: 'ghost sm', icon: 'x', onclick: async () => { await OB.api('DELETE', '/api/sql/saved/' + q.id); loadHistory(); } }))));
      }
    }
    if (h.history && h.history.length) {
      historyBox.appendChild(OB.el('div', { class: 'label', style: 'margin:10px 0 6px' }, 'recent runs'));
      for (const q of h.history) {
        historyBox.appendChild(OB.el('div', { class: 'feed-item' },
          OB.el('div', { class: 'dot ' + (q.ok ? '' : 'red') }),
          OB.el('span', { class: 'mono ellipsis', style: 'font-size:11px;cursor:pointer;flex:1', title: q.sql, onclick: () => setText(q.sql) }, q.sql.slice(0, 100)),
          OB.el('span', { class: 'when' }, OB.fmt.ms(q.duration_ms))));
      }
    }
  }

  // load Monaco with graceful fallback
  const monacoVersion = '0.52.2';
  const loadMonaco = () => new Promise((resolve) => {
    if (window.monaco) return resolve(true);
    const s = document.createElement('script');
    s.src = 'https://cdn.jsdelivr.net/npm/monaco-editor@' + monacoVersion + '/min/vs/loader.js';
    s.onload = () => resolve(true);
    s.onerror = () => resolve(false);
    document.head.appendChild(s);
  });
  const ok = await Promise.race([loadMonaco(), new Promise((r) => setTimeout(() => r('timeout'), 4000))]);
  if (ok === true && window.require) {
    await new Promise((resolve) => {
      window.require.config({ paths: { vs: 'https://cdn.jsdelivr.net/npm/monaco-editor@' + monacoVersion + '/min/vs' } });
      window.require(['vs/editor/editor.main'], async () => {
        editorFrame.innerHTML = '';
        editor = monaco.editor.create(editorFrame, {
          value: "-- OpenBase SQL editor (Monaco)\n-- Tables you create are instantly available over REST:\n--   GET    /api/data/<table>\n--   POST   /api/data/<table>\n--   PATCH  /api/data/<table>/{id}\n--   DELETE /api/data/<table>/{id}\n\nCREATE TABLE devices (\n  id INTEGER PRIMARY KEY AUTOINCREMENT,\n  name TEXT NOT NULL,\n  device_key TEXT UNIQUE NOT NULL,\n  status TEXT DEFAULT 'offline',\n  created_at DATETIME DEFAULT CURRENT_TIMESTAMP\n);\n\nINSERT INTO devices (name, device_key, status) VALUES ('neoguard_001', 'obd_demo', 'online');\n\nSELECT * FROM devices;",
          language: 'sql', theme: 'vs-dark', minimap: { enabled: false },
          fontSize: 12.5, fontFamily: 'JetBrains Mono, monospace', automaticLayout: true,
          scrollBeyondLastLine: false, padding: { top: 12 },
          suggestOnTriggerCharacters: true, wordBasedSuggestions: 'currentDocument',
        });
        // table/column completions from the live schema
        try {
          const tables = (await OB.api('GET', '/api/tables')).tables || [];
          const tableNames = tables.map((t) => t.name);
          const colWords = [];
          for (const t of tables) {
            const ti = await OB.api('GET', '/api/tables/' + t.name);
            (ti.columns || []).forEach((c) => colWords.push({ label: c.name, kind: monaco.languages.CompletionItemKind.Field, insertText: c.name }));
          }
          monaco.languages.registerCompletionItemProvider('sql', {
            provideCompletionItems: () => ({
              suggestions: [
                ...tableNames.map((n) => ({ label: n, kind: monaco.languages.CompletionItemKind.Class, insertText: n })),
                ...['SELECT', 'INSERT INTO', 'UPDATE', 'DELETE FROM', 'CREATE TABLE', 'ALTER TABLE', 'DROP TABLE', 'CREATE INDEX', 'WHERE', 'ORDER BY', 'GROUP BY', 'JOIN', 'LIMIT'].map((k) => ({
                  label: k, kind: monaco.languages.CompletionItemKind.Keyword, insertText: k })),
                ...colWords,
              ],
            }),
          });
        } catch { /* completions are best-effort */ }
        editor.addCommand(monaco.KeyMod.CtrlCmd | monaco.KeyCode.Enter, () => runSQL());
        resolve();
      });
    });
  } else {
    editorFrame.appendChild(fallback);
  }
  root.appendChild(historyCard);
  loadHistory();
});

/* ============================ RELATIONSHIPS ============================ */
OB.addRoute('/database/relationships', async function (root) {
  await OB.load(root, async () => {
    const rels = (await OB.api('GET', '/api/admin/relationships')).relationships || [];
    const cards = OB.el('div', { class: 'grid cols-2' });
    for (const r of rels) {
      cards.appendChild(OB.el('div', { class: 'card', style: 'display:flex;align-items:center;gap:12px' },
        OB.el('div', { style: 'flex:1' },
          OB.el('div', { class: 'mono', style: 'font-size:12.5px' }, r.table, ' ', OB.el('span', { class: 'faint' }, '.' + r.column)),
          OB.el('div', { class: 'muted', style: 'font-size:11.5px' }, 'ON DELETE ' + r.on_delete + ' · ON UPDATE ' + r.on_update)),
        OB.icon('branch', 18),
        OB.el('div', { style: 'flex:1;text-align:right' },
          OB.el('div', { class: 'mono', style: 'font-size:12.5px' }, r.references_table, ' ', OB.el('span', { class: 'faint' }, '.' + r.references_column)),
          OB.el('div', { class: 'muted', style: 'font-size:11.5px' }, 'references'))));
    }
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Relationships'),
      OB.el('span', { class: 'sub' }, rels.length + ' foreign key relationship(s)')));
    root.appendChild(rels.length ? cards : OB.ui.empty('No relationships yet', 'Define foreign keys (REFERENCES) in the table editor or SQL editor to link tables.'));
  });
});

/* ============================ MIGRATIONS ============================ */
OB.addRoute('/database/migrations', async function (root) {
  await OB.load(root, async () => {
    const data = await OB.api('GET', '/api/admin/migrations');
    const runBtn = OB.ui.btn('Apply migration', { cls: 'primary', icon: 'play', onclick: () => {
      const name = OB.el('input', { type: 'text', placeholder: 'add_devices_table' });
      const sql = OB.el('textarea', { placeholder: 'CREATE TABLE …' });
      const modal = OB.ui.modal({ title: 'New migration', wide: true,
        body: OB.el('div', { class: 'form-grid' },
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'SQL (runs in a transaction — all or nothing)'), sql)),
        footer: [OB.ui.btn('Apply', { cls: 'primary', icon: 'play', onclick: async () => {
          try {
            const res = await OB.api('POST', '/api/admin/migrations', { name: name.value, sql: sql.value });
            OB.toast('Migration applied'); modal.close(); OB.renderRoute();
          } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    } });
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Migrations'),
      OB.el('span', { class: 'sub' }, (data.migrations || []).length + ' user migration(s)'),
      OB.el('div', { class: 'page-actions' }, runBtn)));
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'name', label: 'Migration', render: (m) => OB.el('span', { class: 'mono' }, m.name) },
        { key: 'sql', label: 'SQL', render: (m) => OB.el('span', { class: 'muted mono ellipsis', style: 'font-size:11px;max-width:520px;display:inline-block' }, OB.fmt.val(m.sql, 140)) },
        { key: 'applied_at', label: 'Applied', render: (m) => OB.el('span', { class: 'muted' }, OB.fmt.date(m.applied_at)) },
      ],
      rows: data.migrations || [],
      emptyTitle: 'No migrations recorded', emptyDesc: 'Migrations let you evolve the schema in reviewable, repeatable steps.',
    }).el);
    if (data.internal && data.internal.length) {
      root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'System migrations'), OB.el('span', { class: 'sub' }, 'applied by OpenBase automatically')),
        ...data.internal.map((m) => OB.el('div', { class: 'feed-item' },
          OB.el('div', { class: 'dot' }), OB.el('span', { class: 'mono', style: 'font-size:11.5px' }, m.name),
          OB.el('span', { class: 'when' }, OB.fmt.date(m.applied_at))))));
    }
  });
});

/* ============================ BACKUPS ============================ */
OB.addRoute('/database/backups', async function (root) {
  await OB.load(root, async () => {
    const backups = (await OB.api('GET', '/api/admin/backups')).backups || [];
    const refresh = () => OB.renderRoute();
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Backups'),
      OB.el('span', { class: 'sub' }, backups.length + ' snapshot(s) via VACUUM INTO'),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Integrity check', { icon: 'shield', onclick: async () => {
          const r = await OB.api('POST', '/api/admin/db/integrity-check');
          r.ok ? OB.toast('Integrity: ' + r.result) : OB.toast(r.result, 'error');
        } }),
        OB.ui.btn('Create backup', { cls: 'primary', icon: 'db_backup', onclick: async () => {
          try { const r = await OB.api('POST', '/api/admin/backups'); OB.toast('Backup created: ' + r.name); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
        } }))));
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'name', label: 'Backup', render: (b) => OB.el('span', { class: 'mono' }, b.name) },
        { key: 'size', label: 'Size', num: true, render: (b) => OB.el('span', { class: 'muted' }, OB.fmt.bytes(b.size)) },
        { key: 'created_at', label: 'Created', render: (b) => OB.el('span', { class: 'muted' }, OB.fmt.date(b.created_at)) },
      ],
      rows: backups,
      actions: (b) => [
        OB.ui.btn('', { cls: 'ghost sm', icon: 'download', title: 'Download', onclick: () => window.open('/api/admin/backups/' + b.name + '/download', '_blank') }),
        OB.ui.btn('', { cls: 'ghost sm', icon: 'refresh', title: 'Restore', onclick: () => OB.ui.confirm('Restore ' + b.name + '?', 'The current database is replaced with this snapshot. The server reopens the restored database automatically.', async () => {
          try { await OB.api('POST', '/api/admin/backups/' + b.name + '/restore'); OB.toast('Database restored'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
        }, 'Restore') }),
        OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete backup?', b.name + ' will be removed permanently.', async () => {
          try { await OB.api('DELETE', '/api/admin/backups/' + b.name); OB.toast('Backup deleted'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
        }) }),
      ],
      emptyTitle: 'No backups yet', emptyDesc: 'Create a consistent snapshot — restoring replaces the live database.',
    }).el);
  });
});
