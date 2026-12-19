/* Authentication pages: Users, Sessions, API Keys, Roles, Policies. */
'use strict';

/* ============================ USERS ============================ */
OB.addRoute('/auth/users', async function (root) {
  await OB.load(root, async () => {
    let page = 0, search = '';
    const tableBox = OB.el('div');
    const searchInput = OB.el('input', { type: 'search', placeholder: 'Search email or role…', oninput: () => { search = searchInput.value; page = 0; renderRows(); } });

    async function renderRows() {
      const data = await OB.api('GET', '/api/admin/users?limit=25&offset=' + (page * 25) + '&search=' + encodeURIComponent(search));
      OB.clear(tableBox);
      tableBox.appendChild(OB.ui.table({
        columns: [
          { key: 'email', label: 'Email', render: (u) => OB.el('div', { style: 'display:flex;align-items:center;gap:8px' },
            OB.el('div', { class: 'avatar', style: 'width:20px;height:20px;font-size:9px;flex:0 0 20px;display:flex;align-items:center;justify-content:center;border-radius:50%;background:linear-gradient(135deg,#3ecf8e,#2a9d6f);color:#0a0f0c;font-weight:700' }, u.email[0].toUpperCase()),
            OB.el('span', null, u.email)) },
          { key: 'role', label: 'Role', render: (u) => OB.ui.badge(u.role, u.role === 'superadmin' ? 'red' : u.role === 'admin' ? 'amber' : u.role === 'developer' ? 'blue' : '') },
          { key: 'email_verified', label: 'Verified', render: (u) => u.email_verified ? OB.ui.badge('yes', 'green') : OB.el('span', { class: 'faint' }, 'no') },
          { key: 'disabled', label: 'Status', render: (u) => u.disabled ? OB.ui.badge('disabled', 'red') : OB.ui.badge('active', 'green') },
          { key: 'active_sessions', label: 'Sessions', num: true, render: (u) => OB.el('span', { class: 'muted' }, u.active_sessions || 0) },
          { key: 'last_login', label: 'Last login', render: (u) => OB.el('span', { class: 'muted' }, OB.fmt.ago(u.last_login)) },
        ],
        rows: data.users,
        actions: (u) => [
          OB.ui.btn('', { cls: 'ghost sm', icon: 'edit', title: 'Edit', onclick: () => editUser(u) }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'x', title: 'Revoke sessions', onclick: async () => {
            try { const r = await OB.api('POST', '/api/admin/users/' + u.id + '/revoke-sessions'); OB.toast('Revoked ' + r.revoked + ' session(s)'); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
          } }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete ' + u.email + '?', 'The user, their sessions and API keys are removed.', async () => {
            try { await OB.api('DELETE', '/api/admin/users/' + u.id); OB.toast('User deleted'); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }),
        ],
        footer: () => OB.ui.pagination(page, data.total, 25, (p) => { page = p; renderRows(); }),
        emptyTitle: 'No users', emptyDesc: 'Users appear here as they register or when you invite them.',
      }).el);
    }

    function editUser(u) {
      const role = OB.el('select', null, ...['superadmin', 'admin', 'developer', 'authenticated'].map((r) => OB.el('option', { value: r, selected: u.role === r }, r)));
      const disabled = OB.el('input', { type: 'checkbox' }); disabled.checked = !!u.disabled;
      const verified = OB.el('input', { type: 'checkbox' }); verified.checked = !!u.email_verified;
      const pw = OB.el('input', { type: 'password', placeholder: 'leave blank to keep current' });
      const modal = OB.ui.modal({ title: 'Edit ' + u.email, body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Role'), role),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'New password'), pw, OB.el('div', { class: 'hint' }, 'Revokes all sessions when changed')),
        OB.el('label', { class: 'checkbox' }, disabled, 'Disabled'),
        OB.el('label', { class: 'checkbox' }, verified, 'Email verified')),
        footer: [OB.ui.btn('Save', { cls: 'primary', icon: 'check', onclick: async () => {
          const fields = { role: role.value, disabled: disabled.checked, email_verified: verified.checked };
          if (pw.value) fields.password = pw.value;
          try { await OB.api('PATCH', '/api/admin/users/' + u.id, fields); OB.toast('User updated'); modal.close(); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    function createUser() {
      const email = OB.el('input', { type: 'email', placeholder: 'user@example.com' });
      const pw = OB.el('input', { type: 'password', placeholder: 'min 8 characters' });
      const role = OB.el('select', null, ...['authenticated', 'developer', 'admin'].map((r) => OB.el('option', { value: r }, r)));
      const modal = OB.ui.modal({ title: 'Create user', body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Email'), email),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Password'), pw),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Role'), role)),
        footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
          try { await OB.api('POST', '/api/admin/users', { email: email.value, password: pw.value, role: role.value, email_verified: true }); OB.toast('User created'); modal.close(); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Users'),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:180px' }, OB.icon('search'), searchInput),
        OB.ui.btn('Add user', { cls: 'primary', icon: 'plus', onclick: createUser }))));
    root.appendChild(tableBox);
    renderRows();
  });
});

/* ============================ SESSIONS ============================ */
OB.addRoute('/auth/sessions', async function (root) {
  await OB.load(root, async () => {
    const sessions = (await OB.api('GET', '/api/admin/sessions')).sessions || [];
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Sessions'),
      OB.el('span', { class: 'sub' }, sessions.length + ' active session(s)'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => OB.renderRoute() }))));
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'email', label: 'User' },
        { key: 'ip', label: 'IP', render: (s) => OB.el('span', { class: 'mono muted' }, s.ip || '—') },
        { key: 'user_agent', label: 'Client', render: (s) => OB.el('span', { class: 'muted ellipsis', style: 'max-width:340px;display:inline-block' }, OB.fmt.val(s.user_agent, 80)) },
        { key: 'created_at', label: 'Created', render: (s) => OB.el('span', { class: 'muted' }, OB.fmt.ago(s.created_at)) },
        { key: 'last_used', label: 'Last used', render: (s) => OB.el('span', { class: 'muted' }, OB.fmt.ago(s.last_used)) },
        { key: 'expires_at', label: 'Expires', render: (s) => OB.el('span', { class: 'muted' }, OB.fmt.date(s.expires_at)) },
      ],
      rows: sessions,
      actions: (s) => [OB.ui.btn('', { cls: 'ghost sm', icon: 'x', title: 'Revoke', onclick: () => OB.ui.confirm('Revoke session?', s.email + ' will be signed out from this device.', async () => {
        try { await OB.api('DELETE', '/api/admin/sessions/' + s.id); OB.toast('Session revoked'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
      }) })],
      emptyTitle: 'No active sessions', emptyDesc: 'Sign-ins will appear here in real time.',
    }).el);
  });
});

/* ============================ API KEYS ============================ */
OB.addRoute('/auth/keys', async function (root) {
  await OB.load(root, async () => {
    const keys = (await OB.api('GET', '/api/admin/keys')).keys || [];
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'API Keys'),
      OB.el('span', { class: 'sub' }, keys.length + ' key(s)'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create key', { cls: 'primary', icon: 'plus', onclick: () => {
        const name = OB.el('input', { type: 'text', placeholder: 'mobile app' });
        const role = OB.el('select', null, ...['anonymous', 'authenticated', 'service'].map((r) => OB.el('option', { value: r }, r)));
        const modal = OB.ui.modal({ title: 'Create API key', body: OB.el('div', { class: 'form-grid' },
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Role'), role,
            OB.el('div', { class: 'hint' }, 'service bypasses row policies — server-side only'))),
          footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'key', onclick: async () => {
            try {
              const res = await OB.api('POST', '/api/admin/keys', { name: name.value, role: role.value });
              OB.clear(modal.overlay.querySelector('.modal-body'));
              modal.overlay.querySelector('.modal-body').append(
                OB.el('div', { class: 'callout green' }, OB.icon('check'), OB.el('span', null, 'Key created — copy it now, it is shown only once.')),
                OB.el('div', { style: 'height:8px' }),
                OB.ui.copyChip(res.key),
                OB.el('div', { class: 'muted', style: 'margin-top:8px;font-size:11.5px' }, 'Use it with the apikey header: apikey: ' + res.key.slice(0, 16) + '…'));
            } catch (e) { OB.toast(e.message, 'error'); }
          } })] });
      } }))));
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'name', label: 'Name' },
        { key: 'key_prefix', label: 'Prefix', render: (k) => OB.el('span', { class: 'mono muted' }, k.key_prefix + '…') },
        { key: 'role', label: 'Role', render: (k) => OB.ui.badge(k.role, k.role === 'service' ? 'red' : k.role === 'anonymous' ? '' : 'green') },
        { key: 'user_email', label: 'Owner', render: (k) => OB.el('span', { class: 'muted' }, k.user_email || '—') },
        { key: 'last_used', label: 'Last used', render: (k) => OB.el('span', { class: 'muted' }, OB.fmt.ago(k.last_used)) },
        { key: 'disabled', label: 'Status', render: (k) => k.disabled ? OB.ui.badge('disabled', 'red') : OB.ui.badge('active', 'green') },
      ],
      rows: keys,
      actions: (k) => [
        OB.ui.btn('', { cls: 'ghost sm', icon: k.disabled ? 'play' : 'pause', title: k.disabled ? 'Enable' : 'Disable', onclick: async () => {
          try { await OB.api('PATCH', '/api/admin/keys/' + k.id, { disabled: !k.disabled }); OB.toast(k.disabled ? 'Key enabled' : 'Key disabled'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        } }),
        OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete key?', k.name + ' stops working immediately.', async () => {
          try { await OB.api('DELETE', '/api/admin/keys/' + k.id); OB.toast('Key deleted'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        }) }),
      ],
      emptyTitle: 'No API keys', emptyDesc: 'Keys authenticate machines and apps against the generated REST API.',
    }).el);
  });
});

/* ============================ ROLES ============================ */
OB.addRoute('/auth/roles', async function (root) {
  await OB.load(root, async () => {
    const roles = (await OB.api('GET', '/api/admin/roles')).roles || [];
    const custom = roles.filter((r) => !r.builtin);
    const builtin = roles.filter((r) => r.builtin);
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Roles'),
      OB.el('span', { class: 'sub' }, builtin.length + ' built-in · ' + custom.length + ' custom'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create role', { cls: 'primary', icon: 'plus', onclick: () => {
        const name = OB.el('input', { type: 'text', placeholder: 'sensor_reader' });
        const desc = OB.el('input', { type: 'text', placeholder: 'what is this role for?' });
        const modal = OB.ui.modal({ title: 'Create custom role', body: OB.el('div', { class: 'form-grid' },
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Description'), desc)),
          footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
            try { await OB.api('POST', '/api/admin/roles', { name: name.value, description: desc.value }); OB.toast('Role created'); modal.close(); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
          } })] });
      } }))));
    root.appendChild(OB.el('div', { class: 'grid cols-2' },
      ...roles.map((r) => OB.el('div', { class: 'card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:10px' },
          OB.el('b', null, r.name),
          OB.ui.badge(r.builtin ? 'built-in' : 'custom', r.builtin ? '' : 'green'),
          r.builtin ? null : OB.el('span', { class: 'right' }, OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete role ' + r.name + '?', 'Policies referencing this role stop matching it.', async () => {
            try { await OB.api('DELETE', '/api/admin/roles/' + r.name); OB.toast('Role deleted'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }))),
        OB.el('div', { class: 'muted', style: 'font-size:12px' }, r.description || '—')))));
    root.appendChild(OB.el('div', { class: 'callout', style: 'margin-top:16px' },
      OB.icon('shield'),
      OB.el('span', null, 'Roles decide what the dashboard and generated API allow. Custom roles are used in policies: grant them table actions on the Policies page.')));
  });
});

/* ============================ POLICIES ============================ */
OB.addRoute('/auth/policies', async function (root) {
  await OB.load(root, async () => {
    const policies = (await OB.api('GET', '/api/admin/policies')).policies || [];
    const tables = (await OB.api('GET', '/api/tables')).tables.filter((t) => !t.internal);

    function createPolicy() {
      const name = OB.el('input', { type: 'text', placeholder: 'public read' });
      const table = OB.el('select', null, ...tables.map((t) => OB.el('option', { value: t.name }, t.name)));
      const action = OB.el('select', null, ...['read', 'create', 'update', 'delete', '*'].map((a) => OB.el('option', { value: a }, a)));
      const roles = OB.el('input', { type: 'text', value: 'authenticated', placeholder: 'comma-separated roles' });
      const useCond = OB.el('input', { type: 'checkbox' });
      const cField = OB.el('input', { type: 'text', placeholder: 'owner_id' });
      const cOp = OB.el('select', null, ...['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'in'].map((o) => OB.el('option', { value: o }, o)));
      const cVal = OB.el('input', { type: 'text', placeholder: '$user.id' });
      const modal = OB.ui.modal({ title: 'Create policy', wide: true, body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Action'), action),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Table'), table),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Allowed roles'), roles, OB.el('div', { class: 'hint' }, 'anonymous | authenticated | role names | *')),
        OB.el('label', { class: 'checkbox full' }, useCond, 'Row-level condition (users only see rows they own)'),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Condition field'), cField),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Operator'), cOp),
        OB.el('div', { class: 'field full' }, OB.el('label', null, 'Condition value'), cVal, OB.el('div', { class: 'hint' }, '$user.id / $user.email / $user.role reference the caller')),
        OB.el('div', { class: 'callout full' }, OB.el('span', null, 'Example: field owner_id = $user.id restricts each user to their own rows.'))),
        footer: [OB.ui.btn('Create policy', { cls: 'primary', icon: 'shield', onclick: async () => {
          const body = {
            name: name.value || table.value + ' ' + action.value,
            table: table.value, action: action.value,
            allow_roles: roles.value.split(',').map((s) => s.trim()).filter(Boolean),
          };
          if (useCond.checked && cField.value) body.condition = { field: cField.value, op: cOp.value, value: cVal.value };
          try { await OB.api('POST', '/api/admin/policies', body); OB.toast('Policy created'); modal.close(); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Policies'),
      OB.el('span', { class: 'sub' }, policies.length + ' row-level access rule(s)'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create policy', { cls: 'primary', icon: 'plus', onclick: createPolicy }))));

    if (!policies.length) {
      root.appendChild(OB.ui.empty('No policies', 'Without policies, only admins and the service key can touch the generated REST API. Add a policy to open access — for example a public read policy or per-user rows.',
        OB.ui.btn('Create your first policy', { cls: 'primary', icon: 'shield', onclick: createPolicy })));
      return;
    }
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'table_name', label: 'Table', render: (p) => OB.el('span', { class: 'mono' }, p.table_name) },
        { key: 'action', label: 'Action', render: (p) => OB.ui.badge(p.action, 'blue') },
        { key: 'name', label: 'Name' },
        { key: 'allow_roles', label: 'Roles', render: (p) => OB.el('span', { class: 'muted' }, (typeof p.allow_roles === 'string' ? p.allow_roles : (p.allow_roles || []).join(', '))) },
        { key: 'condition', label: 'Condition', render: (p) => p.condition ? OB.el('span', { class: 'mono', style: 'font-size:11px' }, condText(p.condition)) : OB.el('span', { class: 'faint' }, 'full access') },
      ],
      rows: policies,
      actions: (p) => [OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete policy?', p.name + ' stops granting ' + p.action + ' on ' + p.table_name + '.', async () => {
        try { await OB.api('DELETE', '/api/admin/policies/' + p.id); OB.toast('Policy deleted'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
      }) })],
    }).el);
  });

  function condText(c) {
    if (typeof c === 'string') { try { c = JSON.parse(c); } catch { return c; } }
    if (!c || !c.field) return '—';
    return c.field + ' ' + (c.op || 'eq') + ' ' + (c.value === null ? 'null' : c.value);
  }
});
