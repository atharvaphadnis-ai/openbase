/* Monitoring pages: System Health, Server Logs, Security Events, Error Reports. */
'use strict';

/* ============================ SYSTEM HEALTH ============================ */
OB.addRoute('/monitoring/health', async function (root) {
  await OB.load(root, async () => {
    const h = await OB.api('GET', '/api/admin/health');
    const rt = h.realtime || {};
    const db = h.database || {};
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'System Health'),
      OB.el('span', { class: 'sub' }, 'v' + h.version + ' · up ' + OB.fmt.ago(h.start_time || new Date(Date.now() - h.uptime_sec * 1000).toISOString()).replace(' ago', '')),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Integrity check', { icon: 'shield', onclick: async () => {
          const r = await OB.api('POST', '/api/admin/db/integrity-check');
          r.ok ? OB.toast('Database integrity: ' + r.result) : OB.toast(r.result, 'error');
        } }),
        OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => OB.renderRoute() }))));

    root.appendChild(OB.el('div', { class: 'grid cols-4' },
      stat('pulse', 'Uptime', Math.floor(h.uptime_sec / 3600) + 'h ' + Math.floor((h.uptime_sec % 3600) / 60) + 'm'),
      stat('api', 'Requests', h.requests.toLocaleString()),
      stat('bolt', 'Goroutines', h.goroutines),
      stat('chart', 'Heap', h.heap_mb + ' MB'),
      stat('database', 'DB size', OB.fmt.bytes(db.size_bytes)),
      stat('db_backup', 'WAL size', OB.fmt.bytes(db.wal_size_bytes)),
      stat('sql', 'Avg query', OB.fmt.ms(db.avg_query_ms)),
      stat('link', 'DB conns', db.open_connections)));

    root.appendChild(OB.el('div', { class: 'split', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Database')),
        OB.el('div', { class: 'kv' },
          kv('ENGINE', 'SQLite (WAL, foreign keys on)'),
          kv('PAGES', db.page_count + ' × ' + db.page_size + ' B'),
          kv('FREELIST', db.freelist_count),
          kv('IN USE / IDLE', (db.in_use || 0) + ' / ' + (db.idle || 0)),
          kv('WAITS', db.wait_count),
          kv('QUERIES', (db.queries_total || 0).toLocaleString()),
          kv('INTEGRITY', h.db_integrity || 'unknown'))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Runtime')),
        OB.el('div', { class: 'kv' },
          kv('GO', h.go_version),
          kv('OS/ARCH', h.os + '/' + h.arch),
          kv('CPUS', h.cpus),
          kv('GC CYCLES', h.gc_cycles),
          kv('SYS MEMORY', h.sys_mb + ' MB')))));

    const mqtt = h.mqtt || {};
    root.appendChild(OB.el('div', { class: 'split', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Realtime'),
          mqttStatus(mqtt)),
        OB.el('div', { class: 'kv' },
          kv('CONNECTIONS', rt.connections),
          kv('EVENTS SENT', (rt.events_sent || 0).toLocaleString()))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'MQTT'), mqtt.enabled ? OB.ui.badge('enabled', 'green') : OB.ui.badge('disabled', '')),
        OB.el('div', { class: 'kv' },
          kv('MODE', mqtt.mode),
          kv('RUNNING', mqtt.running ? 'yes' : 'no'),
          mqtt.mode === 'builtin' ? kv('LIVE CONNECTIONS', mqtt.live_connections) : kv('EXTERNAL', mqtt.url || '—'),
          mqtt.mode === 'builtin' ? kv('MESSAGES IN', mqtt.messages_in) : kv('CONNECTED', mqtt.connected ? 'yes' : 'no')))));

    function stat(icon, label, value) {
      return OB.el('div', { class: 'stat-card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:9px' },
          OB.el('div', { class: 'stat-icon' }, OB.icon(icon)), OB.el('span', { class: 'label' }, label)),
        OB.el('div', { class: 'value' }, String(value)));
    }
    function kv(k, v) { return [OB.el('div', { class: 'k' }, k), OB.el('div', { class: 'v mono', style: 'font-size:11.5px' }, String(v))]; }
    function mqttStatus() { return OB.ui.badge('ws', 'blue'); }
  });
});

/* ============================ LOG PAGES ============================ */
function logPage(root, params, opts) {
  OB.load(root, async () => {
    const search = OB.el('input', { type: 'search', placeholder: 'Search…' });
    const levelSel = OB.el('select', { onchange: render }, OB.el('option', { value: '' }, 'all levels'), ...['error', 'warn', 'info'].map((l) => OB.el('option', { value: l }, l)));
    const tableBox = OB.el('div');
    let page = 0;
    async function render() {
      const qs = new URLSearchParams({ limit: '100', offset: String(page * 100), ...(levelSel.value ? { level: levelSel.value } : {}), ...(search.value ? { search: search.value } : {}), ...(opts.security ? { security: '1' } : {}), ...(opts.errors ? { level: 'error' } : {}) });
      const data = await OB.api('GET', '/api/admin/logs?' + qs.toString());
      const logs = data.logs || [];
      OB.clear(tableBox);
      tableBox.appendChild(OB.ui.table({
        columns: [
          { key: 'ts', label: 'Time', render: (l) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, l.ts.slice(11, 19)) },
          { key: 'level', label: 'Level', render: (l) => OB.ui.badge(l.level, l.level === 'error' ? 'red' : l.level === 'warn' ? 'amber' : '') },
          { key: 'source', label: 'Source', render: (l) => OB.el('span', { class: 'mono muted' }, l.source) },
          { key: 'message', label: 'Event', render: (l) => OB.el('span', { class: 'mono', style: 'font-size:11.5px' }, l.message) },
          { key: 'meta', label: 'Details', render: (l) => OB.el('span', { class: 'muted ellipsis', style: 'max-width:380px;display:inline-block;font-size:11px' }, l.meta ? OB.fmt.val(JSON.stringify(l.meta), 100) : '—') },
        ],
        rows: logs,
        footer: () => OB.ui.pagination(page, data.total || 0, 100, (p) => { page = p; render(); }),
        emptyTitle: opts.errors ? 'No errors recorded' : 'No events yet',
        emptyDesc: opts.errors ? 'Errors from the server, jobs and webhooks appear here.' : 'Security-relevant actions are tracked for auditing.',
      }).el);
    }
    search.addEventListener('input', () => { page = 0; render(); });
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, opts.title),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:160px' }, OB.icon('search'), search),
        opts.errors ? null : levelSel,
        OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => { page = 0; render(); } }))));
    render();
    root.appendChild(tableBox);
  });
}

OB.addRoute('/monitoring/logs', (root, params) => logPage(root, params, { title: 'Server Logs' }));
OB.addRoute('/monitoring/security', (root, params) => logPage(root, params, { title: 'Security Events', security: true }));
OB.addRoute('/monitoring/errors', (root, params) => logPage(root, params, { title: 'Error Reports', errors: true }));

/* ============================ SETTINGS ============================ */
OB.addRoute('/settings', async function (root) {
  await OB.load(root, async () => {
    const s = await OB.api('GET', '/api/admin/settings');
    const projectName = OB.el('input', { type: 'text', value: s.project_name || '' });
    const publicReg = OB.el('input', { type: 'checkbox' }); publicReg.checked = !!s.public_registration;
    const maxUpload = OB.el('input', { type: 'number', value: s.storage.max_upload_mb });
    const accessTTL = OB.el('input', { type: 'number', value: s.jwt.access_ttl_min });
    const refreshTTL = OB.el('input', { type: 'number', value: s.jwt.refresh_ttl_hours });
    const rps = OB.el('input', { type: 'number', value: s.api.rate_limit_rps });
    const burst = OB.el('input', { type: 'number', value: s.api.rate_limit_burst });
    const reqDays = OB.el('input', { type: 'number', value: s.api.request_log_days });
    const cors = OB.el('input', { type: 'text', value: (s.api.cors_origins || []).join(', '), placeholder: 'https://app.example.com' });
    const hbTimeout = OB.el('input', { type: 'number', value: s.iot.heartbeat_timeout_sec });
    const telRetention = OB.el('input', { type: 'number', value: s.iot.telemetry_retention_days });
    const cmdTimeout = OB.el('input', { type: 'number', value: s.iot.command_timeout_sec });
    const bkAuto = OB.el('input', { type: 'checkbox' }); bkAuto.checked = !!s.backup.auto;
    const bkInterval = OB.el('input', { type: 'number', value: s.backup.interval_hours });
    const bkKeep = OB.el('input', { type: 'number', value: s.backup.keep });
    const smtpEnabled = OB.el('input', { type: 'checkbox' }); smtpEnabled.checked = !!s.smtp.enabled;
    const smtpHost = OB.el('input', { type: 'text', value: s.smtp.host || '' });
    const smtpPort = OB.el('input', { type: 'number', value: s.smtp.port || 587 });
    const smtpUser = OB.el('input', { type: 'text', value: s.smtp.username || '' });
    const smtpPass = OB.el('input', { type: 'password', placeholder: s.smtp.password_configured ? '•••••• (unchanged)' : '' });
    const smtpFrom = OB.el('input', { type: 'text', value: s.smtp.from || '' });

    const save = OB.ui.btn('Save settings', { cls: 'primary', icon: 'check', onclick: async () => {
      try {
        await OB.api('PUT', '/api/admin/settings', {
          project_name: projectName.value,
          public_registration: publicReg.checked,
          storage: { max_upload_mb: parseInt(maxUpload.value, 10) },
          jwt: { access_ttl_min: parseInt(accessTTL.value, 10), refresh_ttl_hours: parseInt(refreshTTL.value, 10) },
          api: { rate_limit_rps: parseInt(rps.value, 10), rate_limit_burst: parseInt(burst.value, 10), request_log_days: parseInt(reqDays.value, 10), cors_origins: cors.value.split(',').map((x) => x.trim()).filter(Boolean) },
          iot: { heartbeat_timeout_sec: parseInt(hbTimeout.value, 10), telemetry_retention_days: parseInt(telRetention.value, 10), command_timeout_sec: parseInt(cmdTimeout.value, 10) },
          backup: { auto: bkAuto.checked, interval_hours: parseInt(bkInterval.value, 10), keep: parseInt(bkKeep.value, 10) },
          smtp: { enabled: smtpEnabled.checked, host: smtpHost.value, port: parseInt(smtpPort.value, 10), username: smtpUser.value, from: smtpFrom.value, ...(smtpPass.value ? { password: smtpPass.value } : {}) },
        });
        OB.store.set('project_name', projectName.value);
        OB.toast('Settings saved');
        OB.renderRoute();
      } catch (e) { OB.toast(e.message, 'error'); }
    } });

    const field = (label, input, hint) => OB.el('div', { class: 'field' }, OB.el('label', null, label), input, hint ? OB.el('div', { class: 'hint' }, hint) : null);

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Settings'),
      OB.el('span', { class: 'sub' }, 'configuration is persisted to openbase.json'),
      OB.el('div', { class: 'page-actions' }, save)));

    root.appendChild(OB.el('div', { class: 'split' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Project')),
        OB.el('div', { class: 'form-grid' },
          field('Project name', projectName),
          OB.el('label', { class: 'checkbox full' }, publicReg, 'Public registration (anyone can sign up)'))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Server'),
          OB.el('span', { class: 'sub' }, 'port ' + s.server.port + ' · read timeout ' + s.server.read_timeout_sec + 's')),
        OB.el('div', { class: 'kv' },
          kv('VERSION', 'v' + s.version),
          kv('PORT', s.server.port),
          kv('DATA DIR', 'data/'),
          kv('DATABASE', 'data/openbase.db (WAL)')))));

    root.appendChild(OB.el('div', { class: 'split', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Security & API')),
        OB.el('div', { class: 'form-grid' },
          field('Access token TTL (minutes)', accessTTL, 'existing sessions keep working until expiry'),
          field('Refresh token TTL (hours)', refreshTTL),
          field('Rate limit (requests/sec)', rps),
          field('Rate limit burst', burst),
          field('Request log retention (days)', reqDays),
          field('Allowed CORS origins', cors, 'comma-separated; empty = same-origin only'))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Storage & Backups')),
        OB.el('div', { class: 'form-grid' },
          field('Max upload size (MB)', maxUpload),
          OB.el('label', { class: 'checkbox full' }, bkAuto, 'Automatic backups'),
          field('Backup interval (hours)', bkInterval),
          field('Keep last N backups', bkKeep)))));

    root.appendChild(OB.el('div', { class: 'split', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'IoT')),
        OB.el('div', { class: 'form-grid' },
          field('Heartbeat timeout (seconds)', hbTimeout, 'devices go offline after this silence'),
          field('Telemetry retention (days)', telRetention),
          field('Command timeout (seconds)', cmdTimeout, 'unacknowledged commands time out'))),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Email (SMTP)'),
          OB.el('span', { class: 'sub' }, 'verification & password resets')),
        OB.el('div', { class: 'form-grid' },
          OB.el('label', { class: 'checkbox full' }, smtpEnabled, 'SMTP enabled'),
          field('Host', smtpHost),
          field('Port', smtpPort),
          field('Username', smtpUser),
          field('Password', smtpPass),
          field('From address', smtpFrom),
          OB.el('div', { class: 'callout full' }, OB.el('span', null, 'Without SMTP, verification/reset links are generated and logged in the activity feed where admins can hand them over.'))))));

    function kv(k, v) { return [OB.el('div', { class: 'k' }, k), OB.el('div', { class: 'v mono', style: 'font-size:11.5px' }, String(v))]; }
  });
});
