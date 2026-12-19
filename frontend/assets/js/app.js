/* ==========================================================================
   OpenBase app shell — boot, first-run wizard, login, sidebar navigation.
   ========================================================================== */
'use strict';

OB.projectName = () => OB.store.get('project_name', 'OpenBase');

/* --------------------------------------------------------------------------
   Route guard
   -------------------------------------------------------------------------- */
OB.PUBLIC_ROUTES = ['/login', '/setup', '/verify-email', '/reset-password', '/forgot-password'];

OB.routeGuard = function (path) {
  const isPublic = OB.PUBLIC_ROUTES.some((p) => path === p || path.startsWith(p + '/'));
  const hasToken = !!OB.store.get('token');
  if (!hasToken && !isPublic) { location.hash = '#/login'; return false; }
  if (hasToken && (path === '/login' || path === '/setup')) { location.hash = '#/overview'; return false; }
  return true;
};

/* --------------------------------------------------------------------------
   First-run setup wizard
   -------------------------------------------------------------------------- */
function renderSetup(root, params) {
  OB.clear(root);
  const err = OB.el('div', { class: 'callout red', style: 'display:none' });
  const showErr = (m) => { err.style.display = 'flex'; OB.clear(err); err.append(OB.icon('alert'), OB.el('span', null, m)); };

  const nameInput = OB.el('input', { type: 'text', placeholder: 'My Backend', value: 'My OpenBase Project' });
  const emailInput = OB.el('input', { type: 'email', placeholder: 'admin@example.com' });
  const pwInput = OB.el('input', { type: 'password', placeholder: 'At least 8 characters' });
  const pw2Input = OB.el('input', { type: 'password', placeholder: 'Repeat password' });
  const submitBtn = OB.ui.btn('Complete setup', { cls: 'primary', icon: 'check', type: 'submit' });

  const form = OB.el('form', { class: 'form-grid', onsubmit: async (e) => {
    e.preventDefault();
    err.style.display = 'none';
    if (!nameInput.value.trim()) return showErr('Project name is required.');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(emailInput.value)) return showErr('Enter a valid email address.');
    if (pwInput.value.length < 8) return showErr('Password must be at least 8 characters.');
    if (pwInput.value !== pw2Input.value) return showErr('Passwords do not match.');
    submitBtn.disabled = true; submitBtn.classList.add('loading');
    try {
      const res = await OB.api('POST', '/api/setup', {
        project_name: nameInput.value.trim(),
        admin_email: emailInput.value.trim(),
        admin_password: pwInput.value,
      });
      OB.store.set('token', res.access_token);
      OB.store.set('refresh', res.refresh_token);
      OB.user = res.user;
      OB.store.set('project_name', res.project.name);
      OB.needsSetup = false;
      renderSetupKeys(res);
    } catch (e2) { showErr(e2.message); submitBtn.disabled = false; submitBtn.classList.remove('loading'); }
  } },
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Project name'), nameInput),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Administrator email'), emailInput),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Administrator password'), pwInput,
      OB.el('div', { class: 'hint' }, 'Used to sign in to this dashboard.')),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Repeat password'), pw2Input),
    OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' }, submitBtn));

  root.appendChild(OB.el('div', { class: 'auth-screen' },
    OB.el('div', { class: 'auth-card wide' },
      OB.el('div', { class: 'auth-logo' }, OB.el('img', { src: '/logo-green.png', alt: 'OpenBase' })),
      OB.el('div', { class: 'auth-title' }, 'Welcome to OpenBase'),
      OB.el('div', { class: 'auth-sub' }, 'First run detected — create your project and administrator account to get started.'),
      err,
      OB.el('div', { class: 'wizard-steps' }, OB.el('div', { class: 'ws done' }), OB.el('div', { class: 'ws' })),
      form)));
}

function renderSetupKeys(res) {
  const root = document.getElementById('app');
  OB.clear(root);
  const keysBody = OB.el('div', { class: 'grid cols-2' },
    OB.el('div', { class: 'card' },
      OB.el('div', { class: 'label' }, 'Public API key (anon)'), OB.el('div', { style: 'height:8px' }),
      OB.ui.copyChip(res.keys.anon_key),
      OB.el('p', { class: 'muted', style: 'font-size:12px' }, 'Safe to embed in browsers and mobile apps. Access is governed by your policies.')),
    OB.el('div', { class: 'card', style: 'border-color:var(--warning-border)' },
      OB.el('div', { class: 'label' }, 'Server-side secret key (service)'), OB.el('div', { style: 'height:8px' }),
      OB.ui.copyChip(res.keys.service_key),
      OB.el('p', { class: 'muted', style: 'font-size:12px' }, 'Bypasses row-level policies. Keep it on the server — never expose it to clients.')));

  root.appendChild(OB.el('div', { class: 'auth-screen' },
    OB.el('div', { class: 'auth-card wide' },
      OB.el('div', { class: 'auth-logo' }, OB.el('img', { src: '/logo-green.png', alt: 'OpenBase' })),
      OB.el('div', { class: 'auth-title' }, 'Your project is ready'),
      OB.el('div', { class: 'auth-sub' }, 'These keys are shown only once. Store the service key securely now.'),
      keysBody,
      OB.el('div', { style: 'display:flex;justify-content:flex-end;margin-top:18px' },
        OB.ui.btn('Open dashboard', { cls: 'primary', icon: 'home', onclick: () => { OB.nav('/overview'); location.reload(); } })))));
}

/* --------------------------------------------------------------------------
   Login screen
   -------------------------------------------------------------------------- */
function renderLogin(root) {
  OB.clear(root);
  const err = OB.el('div', { class: 'callout red', style: 'display:none' });
  const email = OB.el('input', { type: 'email', placeholder: 'admin@example.com' });
  const pw = OB.el('input', { type: 'password', placeholder: 'Password' });
  const btn = OB.ui.btn('Sign in', { cls: 'primary', icon: 'key', type: 'submit' });
  const form = OB.el('form', { class: 'form-grid', onsubmit: async (e) => {
    e.preventDefault(); err.style.display = 'none';
    btn.disabled = true; btn.classList.add('loading');
    try {
      const res = await OB.api('POST', '/api/auth/login', { email: email.value, password: pw.value });
      OB.store.set('token', res.access_token);
      OB.store.set('refresh', res.refresh_token);
      OB.user = res.user;
      OB.nav('/overview');
    } catch (e2) {
      err.style.display = 'flex'; OB.clear(err); err.append(OB.icon('alert'), OB.el('span', null, e2.message));
      btn.disabled = false; btn.classList.remove('loading');
    }
  } },
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Email'), email),
    OB.el('div', { class: 'field' }, OB.el('label', null, 'Password'), pw),
    OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' }, btn));

  root.appendChild(OB.el('div', { class: 'auth-screen' },
    OB.el('div', { class: 'auth-card' },
      OB.el('div', { class: 'auth-logo' }, OB.el('img', { src: '/logo-light.png', alt: 'OpenBase' })),
      OB.el('div', { class: 'auth-title' }, 'OpenBase'),
      OB.el('div', { class: 'auth-sub' }, 'Sign in to your ' + OB.projectName() + ' dashboard.'),
      err, form,
      OB.el('div', { class: 'auth-footer' },
        OB.el('a', { href: '#/forgot-password' }, 'Forgot password?')))));
}

function renderForgot(root) {
  OB.clear(root);
  const email = OB.el('input', { type: 'email', placeholder: 'your@email.com' });
  const note = OB.el('div', { class: 'callout', style: 'display:none' });
  root.appendChild(OB.el('div', { class: 'auth-screen' },
    OB.el('div', { class: 'auth-card' },
      OB.el('div', { class: 'auth-logo' }, OB.el('img', { src: '/logo-light.png', alt: 'OpenBase' })),
      OB.el('div', { class: 'auth-title' }, 'Reset password'),
      OB.el('div', { class: 'auth-sub' }, 'We generate a reset link. If SMTP is configured it is emailed; otherwise an administrator can pass it on from the activity log.'),
      note,
      OB.el('form', { class: 'form-grid', onsubmit: async (e) => {
        e.preventDefault();
        await OB.api('POST', '/api/auth/reset-password-request', { email: email.value });
        note.style.display = 'flex';
        OB.clear(note); note.append(OB.icon('check'), OB.el('span', null, 'If the account exists, a reset link has been generated.'));
      } },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Email'), email),
        OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' },
          OB.ui.btn('Request link', { cls: 'primary', type: 'submit' }))),
      OB.el('div', { class: 'auth-footer' }, OB.el('a', { href: '#/login' }, '← Back to sign in')))));
}

function renderResetPassword(root, params) {
  OB.clear(root);
  const pw = OB.el('input', { type: 'password', placeholder: 'New password (min 8 chars)' });
  const note = OB.el('div', { class: 'callout red', style: 'display:none' });
  root.appendChild(OB.el('div', { class: 'auth-screen' },
    OB.el('div', { class: 'auth-card' },
      OB.el('div', { class: 'auth-title' }, 'Choose a new password'),
      OB.el('div', { class: 'auth-sub' }, 'Resetting with the link from your email or administrator.'),
      note,
      OB.el('form', { class: 'form-grid', onsubmit: async (e) => {
        e.preventDefault();
        try {
          await OB.api('POST', '/api/auth/reset-password', { token: params.token, new_password: pw.value });
          OB.toast('Password updated — sign in now');
          OB.nav('/login');
        } catch (e2) {
          note.style.display = 'flex'; OB.clear(note);
          note.append(OB.icon('alert'), OB.el('span', null, e2.message));
        }
      } },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'New password'), pw),
        OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' },
          OB.ui.btn('Update password', { cls: 'primary', type: 'submit' }))))));
}

function renderVerifyEmail(root, params) {
  OB.clear(root);
  OB.api('POST', '/api/auth/verify-email', { token: params.token })
    .then((r) => {
      root.appendChild(OB.el('div', { class: 'auth-screen' },
        OB.el('div', { class: 'auth-card', style: 'text-align:center' },
          OB.el('div', { class: 'auth-logo' }, OB.icon('check', 30)),
          OB.el('div', { class: 'auth-title' }, 'Email verified'),
          OB.el('div', { class: 'auth-sub' }, r.email + ' is now verified.'),
          OB.ui.btn('Go to sign in', { cls: 'primary', onclick: () => OB.nav('/login') }))));
    })
    .catch((e) => {
      root.appendChild(OB.el('div', { class: 'auth-screen' },
        OB.el('div', { class: 'auth-card', style: 'text-align:center' },
          OB.el('div', { class: 'auth-title' }, 'Verification failed'),
          OB.el('div', { class: 'auth-sub' }, e.message),
          OB.ui.btn('Back', { onclick: () => OB.nav('/login') }))));
    });
}

/* --------------------------------------------------------------------------
   App shell
   -------------------------------------------------------------------------- */
OB.NAV = [
  { group: '', items: [ { path: '/overview', label: 'Overview', icon: 'home' } ] },
  { group: 'Database', items: [
    { path: '/database/tables', label: 'Tables', icon: 'table' },
    { path: '/database/sql', label: 'SQL Editor', icon: 'sql' },
    { path: '/database/relationships', label: 'Relationships', icon: 'branch' },
    { path: '/database/migrations', label: 'Migrations', icon: 'flow' },
    { path: '/database/backups', label: 'Backups', icon: 'db_backup' },
  ] },
  { group: 'Authentication', items: [
    { path: '/auth/users', label: 'Users', icon: 'users' },
    { path: '/auth/sessions', label: 'Sessions', icon: 'clock' },
    { path: '/auth/keys', label: 'API Keys', icon: 'key' },
    { path: '/auth/roles', label: 'Roles', icon: 'shield' },
    { path: '/auth/policies', label: 'Policies', icon: 'shield' },
  ] },
  { group: 'Storage', items: [ { path: '/storage', label: 'Storage', icon: 'storage' } ] },
  { group: 'Realtime', items: [ { path: '/realtime', label: 'Realtime', icon: 'bolt' } ] },
  { group: 'IoT', items: [
    { path: '/iot/devices', label: 'Devices', icon: 'chip' },
    { path: '/iot/groups', label: 'Device Groups', icon: 'folder' },
    { path: '/iot/telemetry', label: 'Telemetry', icon: 'chart' },
    { path: '/iot/commands', label: 'Commands', icon: 'terminal' },
    { path: '/iot/alerts', label: 'Alerts', icon: 'alert' },
    { path: '/iot/mqtt', label: 'MQTT', icon: 'wifi' },
  ] },
  { group: 'API', items: [
    { path: '/api/rest', label: 'REST API', icon: 'api' },
    { path: '/api/docs', label: 'Documentation', icon: 'book' },
    { path: '/api/keys', label: 'Project Keys', icon: 'key' },
    { path: '/api/logs', label: 'Request Logs', icon: 'pulse' },
  ] },
  { group: 'Automation', items: [
    { path: '/automation/webhooks', label: 'Webhooks', icon: 'link' },
    { path: '/automation/jobs', label: 'Scheduled Tasks', icon: 'clock' },
    { path: '/automation/tasks', label: 'Background Jobs', icon: 'flow' },
  ] },
  { group: 'Monitoring', items: [
    { path: '/monitoring/health', label: 'System Health', icon: 'pulse' },
    { path: '/monitoring/logs', label: 'Server Logs', icon: 'book' },
    { path: '/monitoring/security', label: 'Security Events', icon: 'shield' },
    { path: '/monitoring/errors', label: 'Error Reports', icon: 'alert' },
  ] },
  { group: 'Settings', items: [ { path: '/settings', label: 'Settings', icon: 'settings' } ] },
];

OB.pageTitle = function (path) {
  for (const g of OB.NAV) {
    for (const it of g.items) {
      if (path === it.path || path.startsWith(it.path + '/')) return { group: g.group || 'Project', page: it.label, item: it };
    }
  }
  return { group: 'Project', page: 'OpenBase', item: null };
};

OB.buildShell = function () {
  const root = document.getElementById('app');
  OB.clear(root);
  const content = OB.el('main', { class: 'content', id: 'page-content' });

  const sidebar = OB.el('aside', { class: 'sidebar', id: 'sidebar' },
    OB.el('a', { class: 'sidebar-logo', href: '#/overview' },
      OB.el('img', { src: '/logo-light.png', alt: 'OpenBase logo' }),
      OB.el('span', { class: 'wordmark' }, 'OpenBase'),
      OB.el('span', { class: 'badge green env-badge' }, OB.projectName().slice(0, 12))),
    ...OB.NAV.map((g) => OB.el('div', { class: 'nav-group' },
      g.group ? OB.el('div', { class: 'nav-group-title' }, g.group) : null,
      ...g.items.map((it) => OB.el('a', { class: 'nav-item', 'data-path': it.path, href: '#' + it.path },
        OB.icon(it.icon), it.label)))),
    OB.el('div', { class: 'sidebar-footer' },
      OB.el('div', { class: 'avatar' }, (OB.user && OB.user.email ? OB.user.email[0] : 'A').toUpperCase()),
      OB.el('div', { class: 'who' },
        OB.el('div', { class: 'email' }, OB.user ? OB.user.email : ''),
        OB.el('div', { class: 'label' }, OB.user ? OB.user.role : '')),
      OB.el('button', { class: 'logout-btn', title: 'Sign out', onclick: async () => { await OB.logout(); } }, OB.icon('logout'))));

  const crumbs = OB.el('div', { class: 'crumb' });
  const topbar = OB.el('header', { class: 'topbar' },
    crumbs,
    OB.el('div', { class: 'topbar-search' }, OB.icon('search'), OB.el('input', { placeholder: 'Search… (Ctrl+K)' }), OB.el('kbd', null, 'Ctrl K')),
    OB.el('span', { class: 'status-dot', id: 'health-dot', title: 'Server status' }),
    OB.el('span', { class: 'label', id: 'health-label' }, 'online'));

  root.appendChild(OB.el('div', { class: 'layout' }, sidebar,
    OB.el('div', { class: 'main' }, topbar, content)));

  // Ctrl+K focuses search
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
      const input = document.querySelector('.topbar-search input');
      if (input) { e.preventDefault(); input.focus(); }
    }
  });
  OB.contentEl = content;
  OB.crumbsEl = crumbs;
};

OB.updateNav = function () {
  const path = OB.currentPath;
  document.querySelectorAll('.nav-item').forEach((a) => {
    a.classList.toggle('active', path === a.dataset.path || path.startsWith(a.dataset.path + '/'));
  });
  if (OB.crumbsEl) {
    const { group, page } = OB.pageTitle(path);
    OB.clear(OB.crumbsEl);
    OB.crumbsEl.appendChild(OB.el('span', null, group), OB.el('span', { class: 'sep' }, '/'), OB.el('b', null, page));
  }
};

/* --------------------------------------------------------------------------
   Boot
   -------------------------------------------------------------------------- */
OB.boot = async function () {
  // public routes
  OB.addRoute('/setup', renderSetup);
  OB.addRoute('/login', (root) => renderLogin(root));
  OB.addRoute('/forgot-password', (root) => renderForgot(root));
  OB.addRoute('/reset-password', (root, params) => renderResetPassword(root, params));
  OB.addRoute('/verify-email', (root, params) => renderVerifyEmail(root, params));
  // placeholder so the router never 404s before pages register (pages append below)

  window.addEventListener('hashchange', () => OB.handleRoute());
  // first-run detection
  try {
    const st = await (await fetch('/api/setup/status')).json();
    OB.needsSetup = !!st.needs_setup;
  } catch { OB.needsSetup = false; }
  // refresh the user profile on load
  const token = OB.store.get('token');
  if (token) {
    try {
      const me = await OB.api('GET', '/api/auth/me');
      OB.user = me.user;
    } catch {
      OB.store.del('token'); OB.store.del('refresh');
    }
  }
  await OB.handleRoute();
  // health dot
  setInterval(async () => {
    try {
      const r = await fetch('/health');
      const dot = document.getElementById('health-dot');
      const label = document.getElementById('health-label');
      if (dot && r.ok) { dot.className = 'status-dot'; label.textContent = 'online'; }
    } catch {
      const dot = document.getElementById('health-dot');
      const label = document.getElementById('health-label');
      if (dot) { dot.className = 'status-dot offline'; label.textContent = 'offline'; }
    }
  }, 30000);
};

OB.handleRoute = async function () {
  const { path } = OB.parseHash();
  // first-run: everything except the wizard redirects to setup
  if (OB.needsSetup && path !== '/setup' && path !== '/login' && path !== '/verify-email' && path !== '/reset-password') {
    location.hash = '#/setup';
    return;
  }
  const isPublic = OB.PUBLIC_ROUTES.some((p) => path === p || path.startsWith(p + '/'));
  if (!isPublic) {
    // dashboard shell routes need auth + shell
    if (!OB.store.get('token')) { location.hash = '#/login'; return; }
    if (!document.getElementById('sidebar')) OB.buildShell();
    await OB.renderRoute();
    document.getElementById('page-content').scrollTop = 0;
  } else {
    // public screens render bare
    OB.contentEl = null;
    OB.clear(document.getElementById('app'));
    await OB.renderRoute();
  }
};

document.addEventListener('DOMContentLoaded', OB.boot);
