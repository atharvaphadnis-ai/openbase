/* Automation pages: Webhooks, Scheduled Tasks, Background Jobs. */
'use strict';

/* ============================ WEBHOOKS ============================ */
OB.addRoute('/automation/webhooks', async function (root) {
  await OB.load(root, async () => {
    const hooks = (await OB.api('GET', '/api/admin/webhooks')).webhooks || [];
    const EVENTS = ['user.created', 'record.*', 'storage.file_uploaded', 'iot.device_registered',
      'iot.device_connected', 'iot.device_disconnected', 'iot.threshold_exceeded', 'iot.command_acked', 'webhook.test', '*'];
    const refresh = () => OB.renderRoute();

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Webhooks'),
      OB.el('span', { class: 'sub' }, hooks.length + ' webhook(s) — HMAC-signed deliveries with retries'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create webhook', { cls: 'primary', icon: 'plus', onclick: () => {
        const name = OB.el('input', { type: 'text', placeholder: 'notify CI' });
        const url = OB.el('input', { type: 'url', placeholder: 'https://example.com/hook' });
        const events = OB.el('input', { type: 'text', value: 'user.*', placeholder: 'comma-separated events' });
        const secret = OB.el('input', { type: 'text', placeholder: 'auto-generated if empty' });
        const modal = OB.ui.modal({ title: 'Create webhook', body: OB.el('div', { class: 'form-grid' },
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'Target URL'), url),
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'Events'), events,
            OB.el('div', { class: 'hint' }, 'available: ' + EVENTS.join(', '))),
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'Secret (for signature verification)'), secret)),
          footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
            try { await OB.api('POST', '/api/admin/webhooks', { name: name.value, url: url.value, events: events.value.split(',').map((s) => s.trim()).filter(Boolean), secret: secret.value }); OB.toast('Webhook created'); modal.close(); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          } })] });
      } }))));

    if (!hooks.length) {
      root.appendChild(OB.ui.empty('No webhooks yet', 'Webhooks fire on user, database, storage and IoT events — delivered with an HMAC-SHA256 signature.'));
      return;
    }
    root.appendChild(OB.el('div', { class: 'grid cols-2' }, ...hooks.map((h) => {
      const events = (typeof h.events === 'string' ? JSON.parse(h.events || '[]') : h.events) || [];
      const cardBody = OB.el('div');
      return OB.el('div', { class: 'card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:10px' },
          OB.el('b', null, h.name),
          h.enabled ? OB.ui.badge('active', 'green') : OB.ui.badge('disabled', ''),
          OB.el('span', { class: 'muted right', style: 'font-size:11.5px' }, h.successes + '/' + h.deliveries + ' delivered')),
        OB.el('div', { class: 'muted mono ellipsis', style: 'font-size:11.5px' }, h.url),
        OB.el('div', { style: 'display:flex;gap:6px;flex-wrap:wrap;margin-top:8px' }, ...events.map((e) => OB.ui.badge(e, 'blue'))),
        OB.el('div', { class: 'muted', style: 'font-size:11.5px;margin-top:8px' }, 'secret: ' + OB.fmt.val(h.secret, 22) + ' · last delivery ' + OB.fmt.ago(h.last_delivery)),
        OB.el('div', { style: 'display:flex;gap:6px;margin-top:12px' },
          OB.ui.btn('Test', { cls: 'sm', icon: 'send', onclick: async () => {
            const r = await OB.api('POST', '/api/admin/webhooks/' + h.id + '/test');
            r.ok ? OB.toast('Test delivered (' + r.status + ')') : OB.toast('Test failed: ' + (r.error || r.status), 'error');
          } }),
          OB.ui.btn('Deliveries', { cls: 'sm', icon: 'book', onclick: () => deliveriesModal(h) }),
          OB.ui.btn(h.enabled ? 'Disable' : 'Enable', { cls: 'sm', icon: h.enabled ? 'pause' : 'play', onclick: async () => {
            await OB.api('PATCH', '/api/admin/webhooks/' + h.id, { enabled: !h.enabled }); OB.toast(h.enabled ? 'Disabled' : 'Enabled'); refresh();
          } }),
          OB.ui.btn('', { cls: 'sm ghost', icon: 'trash', onclick: () => OB.ui.confirm('Delete webhook ' + h.name + '?', 'Deliveries stop immediately.', async () => {
            try { await OB.api('DELETE', '/api/admin/webhooks/' + h.id); OB.toast('Webhook deleted'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          }) })),
        cardBody);
    })));

    async function deliveriesModal(h) {
      const data = (await OB.api('GET', '/api/admin/webhooks/' + h.id + '/deliveries')).deliveries || [];
      OB.ui.modal({ title: 'Deliveries — ' + h.name, wide: true,
        body: OB.ui.table({
          columns: [
            { key: 'created_at', label: 'Time', render: (d) => OB.el('span', { class: 'muted' }, OB.fmt.date(d.created_at)) },
            { key: 'event', label: 'Event', render: (d) => OB.el('span', { class: 'mono', style: 'font-size:11px' }, d.event) },
            { key: 'status', label: 'Status', render: (d) => OB.ui.badge(d.status, d.status === 'success' ? 'green' : d.status === 'pending' ? 'amber' : 'red') },
            { key: 'response_code', label: 'HTTP', num: true, render: (d) => d.response_code || '—' },
            { key: 'attempts', label: 'Attempts', num: true },
            { key: 'error', label: 'Error', render: (d) => OB.el('span', { class: 'muted' }, OB.fmt.val(d.error, 60)) },
          ],
          rows: data, emptyTitle: 'No deliveries yet',
        }).el });
    }
  });
});

/* ============================ SCHEDULED TASKS ============================ */
OB.addRoute('/automation/jobs', async function (root) {
  await OB.load(root, async () => {
    const jobs = (await OB.api('GET', '/api/admin/jobs')).jobs || [];
    const refresh = () => OB.renderRoute();

    function jobModal() {
      const name = OB.el('input', { type: 'text', placeholder: 'nightly cleanup' });
      const kind = OB.el('select', { onchange: updateForm }, ...['sql', 'http', 'backup'].map((k) => OB.el('option', { value: k }, k)));
      const every = OB.el('input', { type: 'number', value: '3600' });
      const runAt = OB.el('input', { type: 'text', placeholder: '2026-12-25T09:00:00Z (one-shot; empty = recurring)' });
      const sqlI = OB.el('textarea', { placeholder: 'DELETE FROM _request_logs WHERE ts < date(\'now\', \'-7 days\');' });
      const httpUrl = OB.el('input', { type: 'url', placeholder: 'https://example.com/ping' });
      const httpMethod = OB.el('select', null, ...['GET', 'POST'].map((m) => OB.el('option', { value: m }, m)));
      const httpBody = OB.el('textarea', { placeholder: 'optional request body' });
      const dyn = OB.el('div');
      const updateForm = () => {
        OB.clear(dyn);
        if (kind.value === 'sql') dyn.appendChild(OB.el('div', { class: 'field full' }, OB.el('label', null, 'SQL'), sqlI));
        if (kind.value === 'http') dyn.append(
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'URL'), httpUrl),
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Method'), httpMethod),
          OB.el('div', { class: 'field full' }, OB.el('label', null, 'Body'), httpBody));
        if (kind.value === 'backup') dyn.appendChild(OB.el('div', { class: 'callout full' }, OB.el('span', null, 'Creates a full database snapshot (VACUUM INTO).')));
      };
      updateForm();
      const modal = OB.ui.modal({ title: 'Create scheduled task', wide: true, body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Kind'), kind),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Every (seconds, min 10)'), every),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Or one-shot at (ISO)'), runAt),
        dyn),
        footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
          const payload = {};
          if (kind.value === 'sql') payload.sql = sqlI.value;
          if (kind.value === 'http') { payload.url = httpUrl.value; payload.method = httpMethod.value; if (httpBody.value) payload.body = httpBody.value; }
          try {
            await OB.api('POST', '/api/admin/jobs', { name: name.value, kind: kind.value, interval_sec: runAt.value ? 0 : parseInt(every.value, 10) || 3600, run_at: runAt.value || '', payload });
            OB.toast('Task created'); modal.close(); refresh();
          } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Scheduled Tasks'),
      OB.el('span', { class: 'sub' }, jobs.length + ' task(s): SQL, HTTP calls and backups'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create task', { cls: 'primary', icon: 'plus', onclick: jobModal }))));

    if (!jobs.length) { root.appendChild(OB.ui.empty('No scheduled tasks', 'Automate SQL maintenance, HTTP calls to external services and periodic backups.')); return; }
    root.appendChild(OB.el('div', { class: 'grid cols-2' }, ...jobs.map((j) => {
      const payload = (() => { try { return JSON.parse(j.payload || '{}'); } catch { return {}; } })();
      return OB.el('div', { class: 'card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:10px' },
          OB.ui.badge(j.kind, 'blue'), OB.el('b', null, j.name),
          j.enabled ? OB.ui.badge('enabled', 'green') : OB.ui.badge('paused', 'amber'),
          OB.el('span', { class: 'right' })),
        OB.el('div', { class: 'muted', style: 'font-size:11.5px;margin-top:6px' },
          (j.interval_sec >= 10 ? 'every ' + (j.interval_sec >= 3600 ? (j.interval_sec / 3600) + 'h' : (j.interval_sec / 60) + 'm') : 'one-shot ' + OB.fmt.val(j.run_at, 20)) +
          ' · last run ' + OB.fmt.ago(j.last_login || j.last_run)),
        payload.sql ? OB.el('div', { class: 'code-block', style: 'margin-top:10px;font-size:11px' }, payload.sql.slice(0, 200)) : null,
        payload.url ? OB.el('div', { class: 'muted mono', style: 'font-size:11px;margin-top:6px' }, payload.method + ' ' + payload.url) : null,
        OB.el('div', { style: 'display:flex;gap:6px;margin-top:12px' },
          OB.ui.btn('Run now', { cls: 'sm', icon: 'play', onclick: async () => {
            try { const r = await OB.api('POST', '/api/admin/jobs/' + j.id + '/run'); r.status === 'success' ? OB.toast('Done: ' + r.output) : OB.toast('Failed: ' + r.output, 'error'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          } }),
          OB.ui.btn('History', { cls: 'sm', icon: 'book', onclick: async () => {
            const runs = (await OB.api('GET', '/api/admin/jobs/' + j.id + '/runs')).runs || [];
            OB.ui.modal({ title: 'Runs — ' + j.name, wide: true, body: OB.ui.table({
              columns: [
                { key: 'started_at', label: 'Started', render: (r) => OB.el('span', { class: 'muted' }, OB.fmt.date(r.started_at)) },
                { key: 'status', label: 'Status', render: (r) => OB.ui.badge(r.status, r.status === 'success' ? 'green' : 'red') },
                { key: 'output', label: 'Output', render: (r) => OB.el('span', { class: 'muted' }, OB.fmt.val(r.output, 80)) },
              ], rows: runs, emptyTitle: 'No runs yet',
            }).el });
          } }),
          OB.ui.btn(j.enabled ? 'Pause' : 'Resume', { cls: 'sm', icon: j.enabled ? 'pause' : 'play', onclick: async () => {
            await OB.api('PATCH', '/api/admin/jobs/' + j.id, { enabled: !j.enabled }); refresh();
          } }),
          OB.ui.btn('', { cls: 'sm ghost', icon: 'trash', onclick: () => OB.ui.confirm('Delete task?', j.name + ' stops running.', async () => {
            try { await OB.api('DELETE', '/api/admin/jobs/' + j.id); OB.toast('Deleted'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          }) })));
    })));
  });
});

/* ============================ BACKGROUND JOBS ============================ */
OB.addRoute('/automation/tasks', async function (root) {
  await OB.load(root, async () => {
    const tasks = (await OB.api('GET', '/api/admin/background-tasks')).tasks || [];
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Background Jobs'),
      OB.el('span', { class: 'sub' }, 'system maintenance tasks (run automatically)'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => OB.renderRoute() }))));
    root.appendChild(OB.ui.table({
      columns: [
        { key: 'name', label: 'Task', render: (t) => OB.el('span', { class: 'mono' }, t.name) },
        { key: 'interval', label: 'Interval', render: (t) => OB.ui.badge(t.interval, '') },
        { key: 'runs', label: 'Runs', num: true, render: (t) => OB.el('span', { class: 'muted' }, t.runs) },
        { key: 'last_run', label: 'Last run', render: (t) => OB.el('span', { class: 'muted' }, OB.fmt.ago(t.last_run)) },
        { key: 'duration_ms', label: 'Duration', num: true, render: (t) => OB.el('span', { class: 'muted' }, OB.fmt.ms(t.duration_ms)) },
        { key: 'last_error', label: 'Health', render: (t) => t.last_error ? OB.ui.badge('error', 'red') : OB.ui.badge('healthy', 'green') },
      ],
      rows: tasks,
      emptyTitle: 'No background tasks',
      footer: () => OB.el('div', { class: 'table-foot' }, OB.el('span', { class: 'muted' }, 'These tasks cannot be deleted — they keep the system clean and fast.')),
    }).el);
  });
});
