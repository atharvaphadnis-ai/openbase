/* IoT pages: Devices, Groups, Telemetry, Commands, Alerts, MQTT. */
'use strict';

/* ============================ DEVICES ============================ */
OB.addRoute('/iot/devices', async function (root) {
  await OB.load(root, async () => {
    let page = 0, status = '', search = '';
    const tableBox = OB.el('div');
    const searchInput = OB.el('input', { type: 'search', placeholder: 'Search devices…', oninput: () => { search = searchInput.value; page = 0; renderRows(); } });
    const statusSelect = OB.el('select', { onchange: () => { status = statusSelect.value; page = 0; renderRows(); } },
      OB.el('option', { value: '' }, 'all statuses'), OB.el('option', { value: 'online' }, 'online'), OB.el('option', { value: 'offline' }, 'offline'));

    async function renderRows() {
      const qs = new URLSearchParams({ limit: '25', offset: String(page * 25), ...(status ? { status } : {}), ...(search ? { search } : {}) });
      const data = await OB.api('GET', '/api/iot/devices?' + qs.toString());
      OB.clear(tableBox);
      tableBox.appendChild(OB.ui.table({
        columns: [
          { key: 'device_id', label: 'Device', render: (d) => OB.el('div', { style: 'display:flex;align-items:center;gap:9px' },
            OB.el('span', { class: 'status-dot ' + (d.status === 'online' ? '' : 'offline'), title: d.status }),
            OB.el('div', null, OB.el('b', { class: 'mono', style: 'font-size:12px' }, d.device_id), OB.el('div', { class: 'muted', style: 'font-size:11px' }, d.name))) },
          { key: 'group_name', label: 'Group', render: (d) => d.group_name ? OB.ui.badge(d.group_name, 'blue') : OB.el('span', { class: 'faint' }, '—') },
          { key: 'status', label: 'Status', render: (d) => OB.ui.badge(d.status, d.status === 'online' ? 'green' : '') },
          { key: 'readings_24h', label: 'Readings 24h', num: true, render: (d) => OB.el('span', { class: 'muted' }, d.readings_24h) },
          { key: 'last_seen', label: 'Last seen', render: (d) => OB.el('span', { class: 'muted' }, OB.fmt.ago(d.last_seen)) },
          { key: 'enabled', label: 'Enabled', render: (d) => d.enabled ? OB.ui.badge('yes', 'green') : OB.ui.badge('no', 'red') },
        ],
        rows: data.devices,
        onRowClick: (d) => deviceDetail(d),
        actions: (d) => [
          OB.ui.btn('', { cls: 'ghost sm', icon: 'terminal', title: 'Send command', onclick: () => commandModal(d) }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'refresh', title: 'Regenerate token', onclick: () => OB.ui.confirm('Regenerate token?', 'The old token stops working immediately. The device must be updated with the new one.', async () => {
            const r = await OB.api('POST', '/api/iot/devices/' + d.id + '/token');
            OB.ui.modal({ title: 'New device token', body: OB.el('div', { class: 'detail-list' },
              OB.el('div', { class: 'callout amber' }, OB.icon('alert'), OB.el('span', null, 'Shown only once — give it to the device now.')),
              OB.el('div', { style: 'height:8px' }),
              OB.ui.copyChip(r.token)) });
          }, 'Regenerate') }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete device ' + d.device_id + '?', 'Telemetry, commands and alert rules for this device are removed.', async () => {
            try { await OB.api('DELETE', '/api/iot/devices/' + d.id); OB.toast('Device deleted'); renderRows(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }),
        ],
        footer: () => OB.ui.pagination(page, data.total, 25, (p) => { page = p; renderRows(); }),
        emptyTitle: 'No devices registered',
        emptyDesc: 'Register your ESP32, Raspberry Pi or any hardware — each device gets a unique token.',
      }).el);
    }

    async function deviceDetail(d) {
      try {
        const [dev, telem] = await Promise.all([
          OB.api('GET', '/api/iot/devices/' + d.id),
          OB.api('GET', '/api/iot/telemetry/' + d.device_id + '?limit=50'),
        ]);
        const keys = (await OB.api('GET', '/api/iot/telemetry/' + d.device_id + '/metrics')).metrics || [];
        const detail = OB.el('div', { class: 'detail-list' },
          row('Device ID', dev.device_id), row('Name', dev.name), row('Group', dev.group_name || '—'),
          row('Status', dev.status), row('Last seen', OB.fmt.ago(dev.last_seen)),
          row('Registered', OB.fmt.date(dev.created_at)),
          row('Metadata', OB.fmt.val(dev.metadata, 120)));
        const rows = (telem.records || []).slice().reverse();
        const chartCanvas = OB.el('canvas');
        const series = keys.filter((k) => k !== 'device_id' && k !== 'ts').slice(0, 3).map((k, i) => ({
          data: rows.map((r) => (r.data && typeof r.data[k] === 'number') ? r.data[k] : 0),
          color: ['#3ecf8e', '#4ba8ff', '#f7b955'][i] || '#4ba8ff', off: 0,
        }));
        OB.ui.modal({
          title: dev.device_id, wide: true,
          body: OB.el('div', null,
            detail,
            OB.el('div', { style: 'height:14px' }),
            OB.el('div', { class: 'label' }, 'recent telemetry'),
            OB.el('div', { class: 'chart-box' }, chartCanvas),
            series.length ? OB.el('div', { class: 'chart-legend' }, series.map((s, i) =>
              OB.el('div', { class: 'item' }, OB.el('div', { class: 'swatch', style: 'background:' + s.color }), keys[i]))) : null,
            OB.el('div', { style: 'height:10px' }),
            OB.el('div', { class: 'label' }, 'latest readings'),
            OB.el('div', { class: 'console', style: 'max-height:180px' },
              ...rows.slice(-12).map((r) => OB.el('div', null, OB.el('span', { class: 'ts' }, r.ts), OB.fmt.json(r.data))))),
          footer: [OB.ui.btn('View telemetry', { icon: 'chart', onclick: () => { OB.nav('/iot/telemetry?device=' + dev.device_id); } }),
            OB.ui.btn('Send command', { cls: 'primary', icon: 'terminal', onclick: () => commandModal(dev) })],
        });
        requestAnimationFrame(() => OB.charts.line(chartCanvas, series, { x0: 0, x1: Math.max(1, rows.length - 1) }));
      } catch (e) { OB.toast(e.message, 'error'); }
    }

    function commandModal(d) {
      const cmd = OB.el('input', { type: 'text', placeholder: 'reboot' });
      const payload = OB.el('textarea', { placeholder: '{"delay": 5}' });
      const timeout = OB.el('input', { type: 'number', value: '60' });
      const modal = OB.ui.modal({ title: 'Send command → ' + d.device_id, body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Command'), cmd),
        OB.el('div', { class: 'field full' }, OB.el('label', null, 'Payload (JSON)'), payload),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Timeout (seconds)'), timeout)),
        footer: [OB.ui.btn('Send', { cls: 'primary', icon: 'send', onclick: async () => {
          let pl = undefined;
          if (payload.value.trim()) { try { pl = JSON.parse(payload.value); } catch { return OB.toast('Payload must be valid JSON', 'error'); } }
          try {
            const res = await OB.api('POST', '/api/iot/commands', { device_id: d.device_id, command: cmd.value, payload: pl, timeout_secs: parseInt(timeout.value, 10) || 60 });
            OB.toast('Command ' + res.status + ' — id ' + res.id.slice(4, 12));
            modal.close();
          } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    function registerDevice() {
      const deviceID = OB.el('input', { type: 'text', placeholder: 'neoguard_001' });
      const name = OB.el('input', { type: 'text', placeholder: 'friendly name' });
      const group = OB.el('input', { type: 'text', placeholder: 'group name (optional)' });
      const fw = OB.el('input', { type: 'text', placeholder: 'firmware version (optional)' });
      const modal = OB.ui.modal({ title: 'Register device', body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Device ID'), deviceID, OB.el('div', { class: 'hint' }, 'unique, used in MQTT topics and telemetry')),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Group'), group),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Firmware'), fw)),
        footer: [OB.ui.btn('Register', { cls: 'primary', icon: 'chip', onclick: async () => {
          try {
            const res = await OB.api('POST', '/api/iot/devices', {
              device_id: deviceID.value, name: name.value || deviceID.value,
              group_id: group.value, metadata: fw.value ? { firmware: fw.value } : undefined,
            });
            OB.clear(modal.overlay.querySelector('.modal-body'));
            modal.overlay.querySelector('.modal-body').append(
              OB.el('div', { class: 'callout green' }, OB.icon('check'), OB.el('span', null, 'Device registered — token shown only once.')),
              OB.el('div', { style: 'height:8px' }),
              OB.ui.copyChip(res.token),
              OB.el('div', { class: 'muted', style: 'margin-top:10px;font-size:11.5px' },
                'HTTP: POST /api/iot/telemetry with Authorization: Bearer <token>',
                OB.el('br'), 'MQTT: username ' + res.device_id + ', password <token>',
                OB.el('br'), 'WebSocket: /api/iot/ws?token=' + res.token.slice(0, 12) + '…'));
          } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Devices'),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:160px' }, OB.icon('search'), searchInput),
        statusSelect,
        OB.ui.btn('Register device', { cls: 'primary', icon: 'plus', onclick: registerDevice }))));
    root.appendChild(tableBox);
    renderRows();

    function row(k, v) { return OB.el('div', { class: 'row' }, OB.el('div', { class: 'k' }, k), OB.el('div', { class: 'v' }, v)); }
  });
});

/* ============================ GROUPS ============================ */
OB.addRoute('/iot/groups', async function (root) {
  await OB.load(root, async () => {
    const groups = (await OB.api('GET', '/api/iot/groups')).groups || [];
    const refresh = () => OB.renderRoute();
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Device Groups'),
      OB.el('span', { class: 'sub' }, groups.length + ' group(s)'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Create group', { cls: 'primary', icon: 'plus', onclick: () => {
        const name = OB.el('input', { type: 'text', placeholder: 'warehouse' });
        const desc = OB.el('input', { type: 'text', placeholder: 'description' });
        const modal = OB.ui.modal({ title: 'Create device group', body: OB.el('div', { class: 'form-grid' },
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
          OB.el('div', { class: 'field' }, OB.el('label', null, 'Description'), desc)),
          footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
            try { await OB.api('POST', '/api/iot/groups', { name: name.value, description: desc.value }); OB.toast('Group created'); modal.close(); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          } })] });
      } }))));
    if (!groups.length) { root.appendChild(OB.ui.empty('No groups', 'Group devices by site, function or firmware to keep fleets organized.')); return; }
    root.appendChild(OB.el('div', { class: 'grid cols-3' }, ...groups.map((g) =>
      OB.el('div', { class: 'card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:10px' },
          OB.el('div', { class: 'stat-icon blue' }, OB.icon('folder', 14)),
          OB.el('b', null, g.name),
          OB.ui.badge(g.device_count + ' devices', ''),
          OB.el('span', { class: 'right' }, OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete group ' + g.name + '?', 'Devices in this group become ungrouped.', async () => {
            try { await OB.api('DELETE', '/api/iot/groups/' + g.id); OB.toast('Group deleted'); refresh(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }))),
        OB.el('div', { class: 'muted', style: 'font-size:12px' }, g.description || '—')))));
  });
});

/* ============================ TELEMETRY ============================ */
OB.addRoute('/iot/telemetry', async function (root, params) {
  await OB.load(root, async () => {
    const devices = (await OB.api('GET', '/api/iot/devices?limit=500')).devices || [];
    let device = params.device || (devices[0] && devices[0].device_id) || '';
    let metric = '';
    let interval = '';
    let live = false;
    let unsub = null;

    const deviceSel = OB.el('select', { onchange: () => { device = deviceSel.value; refresh(); } },
      ...devices.map((d) => OB.el('option', { value: d.device_id, selected: d.device_id === device }, d.device_id + ' — ' + d.name)));
    const metricSel = OB.el('select', { onchange: () => { metric = metricSel.value; refresh(); } }, OB.el('option', { value: '' }, 'raw readings'));
    const intervalSel = OB.el('select', { onchange: () => { interval = intervalSel.value; refresh(); } },
      OB.el('option', { value: '' }, 'raw'), ...['1m', '5m', '15m', '1h', '1d'].map((i) => OB.el('option', { value: i }, 'avg / ' + i)));
    const chartCanvas = OB.el('canvas');
    const latestBox = OB.el('div', { class: 'grid cols-4', style: 'margin-bottom:14px' });

    async function refresh() {
      if (!device) return;
      {
        const metrics = (await OB.api('GET', '/api/iot/telemetry/' + device + '/metrics')).metrics || [];
        const usable = metrics.filter((m2) => m2 !== 'device_id' && m2 !== 'ts');
        OB.clear(metricSel);
        metricSel.append(OB.el('option', { value: '' }, 'raw readings'));
        for (const m of usable) metricSel.append(OB.el('option', { value: m }, m));
        if (!metric && usable.length) { metric = usable[0]; metricSel.value = metric; }
      }
      const from = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
      let rows, seriesData;
      if (interval && metric) {
        const agg = await OB.api('GET', '/api/iot/telemetry/' + device + '?from=' + from + '&interval=' + interval + '&metrics=' + metric);
        rows = agg.series || [];
        seriesData = rows.map((r) => r[metric] || 0);
      } else {
        const raw = await OB.api('GET', '/api/iot/telemetry/' + device + '?from=' + from + '&limit=1000');
        rows = (raw.records || []).slice().reverse();
        seriesData = metric ? rows.map((r) => (r.data && typeof r.data[metric] === 'number') ? r.data[metric] : 0) : [];
      }
      // latest values
      OB.clear(latestBox);
      const last = (rows[rows.length - 1] || {}).data;
      if (last) {
        for (const [k, v] of Object.entries(last).slice(0, 4)) {
          latestBox.appendChild(OB.el('div', { class: 'stat-card' },
            OB.el('span', { class: 'label' }, k), OB.el('div', { class: 'value' }, String(v))));
        }
      }
      requestAnimationFrame(() => {
        OB.charts.line(chartCanvas, [{ data: seriesData, color: '#3ecf8e' }],
          { x0: 0, x1: Math.max(1, seriesData.length - 1), labels: rows.map((r) => (r.ts || '').slice(11, 16)) });
      });
    }

    const liveToggle = () => {
      live = !live;
      if (live) {
        if (!device) return OB.toast('Register a device first', 'error');
        liveBtn.textContent = 'Pause live';
        liveBtn.classList.add('primary');
        unsub = OB.realtime.subscribe('telemetry:' + device, (msg) => {
          if (msg.event !== 'telemetry') return;
          OB.clear(latestBox);
          for (const [k, v] of Object.entries(msg.data || {}).slice(0, 4)) {
            if (k === 'device_id' || k === 'ts') continue;
            latestBox.appendChild(OB.el('div', { class: 'stat-card' }, OB.el('span', { class: 'label' }, k), OB.el('div', { class: 'value' }, String(v))));
          }
        });
        OB.toast('Live stream on — send telemetry to watch it update');
      } else {
        liveBtn.textContent = 'Go live';
        liveBtn.classList.remove('primary');
        if (unsub) { unsub(); unsub = null; }
      }
    };
    const liveBtn = OB.ui.btn('Go live', { icon: 'bolt', onclick: liveToggle });

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Telemetry'),
      OB.el('span', { class: 'sub' }, 'custom sensor schemas, time-range filtering, aggregation'),
      OB.el('div', { class: 'page-actions' },
        liveBtn,
        OB.ui.btn('Export CSV', { icon: 'download', onclick: () => device && window.open('/api/iot/telemetry/' + device + '/export', '_blank') }))));
    if (!devices.length) {
      root.appendChild(OB.ui.empty('No devices yet', 'Telemetry arrives when a registered device sends its first reading. Register devices on the Devices page.'));
      return;
    }
    root.appendChild(OB.el('div', { class: 'card', style: 'display:flex;gap:10px;flex-wrap:wrap;align-items:center' },
      OB.el('div', { class: 'field', style: 'min-width:200px' }, OB.el('label', null, 'Device'), deviceSel),
      OB.el('div', { class: 'field', style: 'min-width:150px' }, OB.el('label', null, 'Metric'), metricSel),
      OB.el('div', { class: 'field', style: 'min-width:120px' }, OB.el('label', null, 'Interval'), intervalSel)));
    root.appendChild(latestBox);
    root.appendChild(OB.el('div', { class: 'card' }, OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Last 24 hours'), OB.el('span', { class: 'label right' }, interval ? 'aggregated / ' + interval : 'raw')), OB.el('div', { class: 'chart-box', style: 'height:260px' }, chartCanvas)));
    refresh();
  });
});

/* ============================ COMMANDS ============================ */
OB.addRoute('/iot/commands', async function (root) {
  await OB.load(root, async () => {
    const devices = (await OB.api('GET', '/api/iot/devices?limit=500')).devices || [];
    let status = '', device = '';
    const tableBox = OB.el('div');
    const refresh = async () => {
      const qs = new URLSearchParams({ limit: '50', ...(status ? { status } : {}), ...(device ? { device_id: device } : {}) });
      const data = await OB.api('GET', '/api/iot/commands?' + qs.toString());
      OB.clear(tableBox);
      tableBox.appendChild(OB.ui.table({
        columns: [
          { key: 'command', label: 'Command', render: (c) => OB.el('span', { class: 'mono' }, c.command) },
          { key: 'device_id', label: 'Device', render: (c) => OB.el('span', { class: 'mono muted' }, c.device_id) },
          { key: 'payload', label: 'Payload', render: (c) => OB.el('span', { class: 'muted mono ellipsis', style: 'font-size:11px;max-width:260px;display:inline-block' }, OB.fmt.val(c.payload, 70)) },
          { key: 'status', label: 'Status', render: (c) => OB.ui.badge(c.status, c.status === 'success' ? 'green' : c.status === 'failed' || c.status === 'timeout' ? 'red' : c.status === 'sent' ? 'blue' : 'amber') },
          { key: 'response', label: 'Response', render: (c) => OB.el('span', { class: 'muted ellipsis', style: 'max-width:220px;display:inline-block;font-size:11.5px' }, OB.fmt.val(c.response, 60)) },
          { key: 'created_at', label: 'Sent', render: (c) => OB.el('span', { class: 'muted' }, OB.fmt.ago(c.created_at)) },
        ],
        rows: data.commands,
        emptyTitle: 'No commands yet', emptyDesc: 'Send commands to devices from here or the Devices page.',
      }).el);
    };
    const statusSel = OB.el('select', { onchange: () => { status = statusSel.value; refresh(); } },
      OB.el('option', { value: '' }, 'all statuses'),
      ...['pending', 'sent', 'success', 'failed', 'timeout'].map((s) => OB.el('option', { value: s }, s)));
    const deviceSel = OB.el('select', { onchange: () => { device = deviceSel.value; refresh(); } },
      OB.el('option', { value: '' }, 'all devices'), ...devices.map((d) => OB.el('option', { value: d.device_id }, d.device_id)));

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Commands'),
      OB.el('span', { class: 'sub' }, 'remote control with acknowledgements and timeouts'),
      OB.el('div', { class: 'page-actions' }, statusSel, deviceSel,
        OB.ui.btn('Refresh', { icon: 'refresh', onclick: refresh }))));
    root.appendChild(tableBox);
    refresh();
  });
});

/* ============================ ALERTS ============================ */
OB.addRoute('/iot/alerts', async function (root) {
  await OB.load(root, async () => {
    const rules = (await OB.api('GET', '/api/iot/alert-rules')).rules || [];
    const alerts = (await OB.api('GET', '/api/iot/alerts?limit=100')).alerts || [];
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Alerts'),
      OB.el('span', { class: 'sub' }, rules.length + ' rule(s) · ' + alerts.filter((a) => !a.acknowledged).length + ' open alert(s)'),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Refresh', { icon: 'refresh', onclick: () => OB.renderRoute() }),
        OB.ui.btn('Create rule', { cls: 'primary', icon: 'plus', onclick: async () => {
          const devices = (await OB.api('GET', '/api/iot/devices?limit=500')).devices || [];
          const name = OB.el('input', { type: 'text', placeholder: 'temperature too high' });
          const deviceSel = OB.el('select', null, OB.el('option', { value: '' }, 'all devices'), ...devices.map((d) => OB.el('option', { value: d.device_id }, d.device_id)));
          const metric = OB.el('input', { type: 'text', placeholder: 'temperature' });
          const op = OB.el('select', null, ...['gt', 'gte', 'lt', 'lte', 'eq'].map((o) => OB.el('option', { value: o }, o)));
          const threshold = OB.el('input', { type: 'number', step: 'any', placeholder: '35' });
          const modal = OB.ui.modal({ title: 'Create alert rule', body: OB.el('div', { class: 'form-grid' },
            OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name),
            OB.el('div', { class: 'field' }, OB.el('label', null, 'Device'), deviceSel),
            OB.el('div', { class: 'field' }, OB.el('label', null, 'Metric'), metric),
            OB.el('div', { class: 'field' }, OB.el('label', null, 'Operator'), op),
            OB.el('div', { class: 'field' }, OB.el('label', null, 'Threshold'), threshold)),
            footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'alert', onclick: async () => {
              try { await OB.api('POST', '/api/iot/alert-rules', { name: name.value, device_id: deviceSel.value, metric: metric.value, operator: op.value, threshold: parseFloat(threshold.value) }); OB.toast('Rule created'); modal.close(); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
            } })] });
        } }))));

    root.appendChild(OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Threshold rules')),
      OB.ui.table({
        columns: [
          { key: 'name', label: 'Name' },
          { key: 'device_id', label: 'Device', render: (r) => OB.el('span', { class: 'mono muted' }, r.device_id || 'all') },
          { key: 'metric', label: 'Metric', render: (r) => OB.el('span', { class: 'mono' }, r.metric) },
          { key: 'rule', label: 'Condition', render: (r) => OB.ui.badge(r.operator + ' ' + r.threshold, 'blue') },
          { key: 'enabled', label: 'Status', render: (r) => r.enabled ? OB.ui.badge('active', 'green') : OB.ui.badge('off', '') },
        ],
        rows: rules,
        actions: (r) => [OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete rule?', r.name + ' stops evaluating on new readings.', async () => {
          try { await OB.api('DELETE', '/api/iot/alert-rules/' + r.id); OB.toast('Rule deleted'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        }) })],
        emptyTitle: 'No rules', emptyDesc: 'Alerts fire when a telemetry metric crosses a threshold.',
      }).el));

    root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Alert history')),
      OB.ui.table({
        columns: [
          { key: 'ts', label: 'Time', render: (a) => OB.el('span', { class: 'muted' }, OB.fmt.date(a.ts)) },
          { key: 'device_id', label: 'Device', render: (a) => OB.el('span', { class: 'mono muted' }, a.device_id) },
          { key: 'metric', label: 'Metric', render: (a) => OB.el('span', { class: 'mono' }, a.metric) },
          { key: 'message', label: 'Detail', render: (a) => OB.el('span', { class: 'muted' }, a.message) },
          { key: 'acknowledged', label: 'State', render: (a) => a.acknowledged ? OB.ui.badge('ack', '') : OB.ui.badge('open', 'amber') },
        ],
        rows: alerts,
        actions: (a) => a.acknowledged ? [] : [OB.ui.btn('', { cls: 'ghost sm', icon: 'check', title: 'Acknowledge', onclick: async () => {
          try { await OB.api('POST', '/api/iot/alerts/' + a.id + '/ack'); OB.toast('Acknowledged'); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        } })],
        emptyTitle: 'No alerts', emptyDesc: 'Healthy so far — alerts raised by threshold rules appear here.',
      }).el));
  });
});

/* ============================ MQTT ============================ */
OB.addRoute('/iot/mqtt', async function (root) {
  await OB.load(root, async () => {
    const status = await OB.api('GET', '/api/iot/mqtt');
    const enabled = OB.el('input', { type: 'checkbox' }); enabled.checked = !!status.enabled;
    const mode = OB.el('select', null, OB.el('option', { value: 'builtin', selected: status.mode === 'builtin' }, 'built-in broker'), OB.el('option', { value: 'external', selected: status.mode === 'external' }, 'external broker'));
    const host = OB.el('input', { type: 'text', value: status.host || '0.0.0.0' });
    const port = OB.el('input', { type: 'number', value: status.port || 1883 });
    const url = OB.el('input', { type: 'url', value: status.url || '', placeholder: 'tcp://user:pass@broker.local:1883' });
    const username = OB.el('input', { type: 'text', value: status.username || '' });
    const password = OB.el('input', { type: 'password', placeholder: status.password_configured ? '•••••• (unchanged)' : '' });
    const prefix = OB.el('input', { type: 'text', value: status.prefix || 'openbase' });

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'MQTT'),
      OB.el('span', { class: 'sub' }, 'built-in broker or external broker integration'),
      OB.el('div', { class: 'page-actions' },
        OB.ui.btn('Test connection', { icon: 'wifi', onclick: async () => {
          const r = await OB.api('POST', '/api/iot/mqtt/test');
          r.ok ? OB.toast('Connection successful') : OB.toast('Failed: ' + (r.error || 'not running'), 'error');
        } }))));

    // live status card
    const statusCard = OB.el('div', { class: 'card', style: 'margin-bottom:16px' });
    const renderStatus = (st) => {
      OB.clear(statusCard);
      statusCard.appendChild(OB.el('div', { class: 'kv' },
        kv('RUNNING', st.running ? 'yes' : 'no'),
        kv('MODE', st.mode),
        kv('TOPIC PREFIX', st.prefix),
        st.mode === 'builtin' ? kv('LISTENING', st.addr || '—') : kv('EXTERNAL URL', st.url || '—'),
        st.mode === 'builtin' ? kv('LIVE CONNECTIONS', st.live_connections) : kv('CONNECTED', st.connected ? 'yes' : 'no'),
        st.mode === 'builtin' ? kv('TOTAL CONNECTIONS', st.total_connections) : kv('CLIENT ID', st.client_id || '—'),
        st.mode === 'builtin' ? kv('MESSAGES IN', st.messages_in) : null,
        st.mode === 'builtin' ? kv('MESSAGES OUT', st.messages_out) : null,
        kv('TELEMETRY TOPIC', st.prefix + '/devices/{device_id}/telemetry'),
        kv('COMMAND TOPIC', st.prefix + '/devices/{device_id}/commands')));
    };
    renderStatus(status);

    root.appendChild(statusCard);
    root.appendChild(OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Configuration'), OB.el('span', { class: 'sub' }, 'changes apply immediately')),
      OB.el('div', { class: 'form-grid' },
        OB.el('label', { class: 'checkbox' }, enabled, 'MQTT enabled'),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Mode'), mode),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Built-in host'), host),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Built-in port'), port),
        OB.el('div', { class: 'field full' }, OB.el('label', null, 'External broker URL'), url, OB.el('div', { class: 'hint' }, 'required for external mode, e.g. tcp://broker.hivemq.com:1883')),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'External username'), username),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'External password'), password),
        OB.el('div', { class: 'field full' }, OB.el('label', null, 'Topic prefix'), prefix),
        OB.el('div', { class: 'full', style: 'display:flex;justify-content:flex-end' },
          OB.ui.btn('Save & restart MQTT', { cls: 'primary', icon: 'check', onclick: async () => {
            const body = { enabled: enabled.checked, mode: mode.value, host: host.value, port: parseInt(port.value, 10) || 1883, username: username.value, prefix: prefix.value };
            if (mode.value === 'external') body.url = url.value;
            if (password.value) body.password = password.value;
            try {
              const r = await OB.api('PUT', '/api/iot/mqtt', body);
              if (!r.ok) { OB.toast('Saved, but: ' + r.error, 'error'); } else { OB.toast('MQTT restarted'); }
              renderStatus(r.status || await OB.api('GET', '/api/iot/mqtt'));
            } catch (e) { OB.toast(e.message, 'error'); }
          } })))));

    root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Connecting devices')),
      OB.el('div', { class: 'code-block' },
        '# Built-in broker: authenticate with device credentials\n' +
        'mqtt.username = ' + (status.prefix ? 'device_id' : 'device_id') + '        # e.g. neoguard_001\n' +
        'mqtt.password = device token        # obd_… from the Devices page\n\n' +
        '# Publish telemetry (ingested automatically):\n' +
        'mosquitto_pub -h <host> -p ' + (status.port || 1883) + ' -u neoguard_001 -P <obd_token> \\\n' +
        '  -t ' + (status.prefix || 'openbase') + '/devices/neoguard_001/telemetry \\\n' +
        '  -m \'{"temperature": 22.5, "humidity": 60}\'\n\n' +
        '# Subscribe to commands:\n' +
        'mosquitto_sub -h <host> -p ' + (status.port || 1883) + ' -u neoguard_001 -P <obd_token> \\\n' +
        '  -t ' + (status.prefix || 'openbase') + '/devices/neoguard_001/commands')));

    function kv(k, v) { return [OB.el('div', { class: 'k' }, k), OB.el('div', { class: 'v mono', style: 'font-size:11.5px' }, String(v))]; }
  });
});
