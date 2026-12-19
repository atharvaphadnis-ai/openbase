/* Overview — project dashboard: usage metrics, charts, recent activity, system status. */
'use strict';

OB.addRoute('/overview', async function (root) {
  await OB.load(root, async () => {
    const data = await OB.api('GET', '/api/admin/overview');

    const statCards = OB.el('div', { class: 'grid cols-4' },
      statCard('users', 'Users', data.users.total, data.users.verified + ' verified'),
      statCard('database', 'Tables', data.database.tables, OB.fmt.num(data.database.records) + ' records'),
      statCard('chip', 'Devices', data.iot.devices, data.iot.online + ' online', data.iot.online > 0 ? '' : 'blue'),
      statCard('storage', 'Storage', OB.fmt.bytes(data.storage.bytes), data.storage.files + ' files'),
      statCard('bolt', 'Realtime', data.realtime.connections, OB.fmt.num(data.realtime.events_sent) + ' events'),
      statCard('chart', 'Telemetry (24h)', OB.fmt.num(data.iot.readings_24h), 'ingested readings'),
      statCard('api', 'API (today)', OB.fmt.num(data.api.requests_today), OB.fmt.num(data.api.requests_7d) + ' last 7d'),
      statCard('alert', 'Open alerts', data.iot.open_alerts, data.iot.pending_commands + ' pending cmds', data.iot.open_alerts > 0 ? 'amber' : ''));

    // charts: requests + telemetry hourly
    const hourLabel = (h) => {
      const m = h.match(/T(\d{2})$/);
      return m ? m[1] + ':00' : h;
    };
    const fillSeries = (rows, lastN) => {
      const map = {};
      for (const r of rows) map[r.hour] = r.n;
      const now = new Date();
      const out = [], labels = [];
      for (let i = lastN - 1; i >= 0; i--) {
        const d = new Date(now.getTime() - i * 3600000);
        const key = d.toISOString().slice(0, 13);
        out.push(map[key] || 0);
        labels.push(String(d.getUTCHours()).padStart(2, '0') + ':00');
      }
      return { out, labels };
    };
    const reqS = fillSeries(data.charts.requests_hourly || [], 24);
    const telS = fillSeries(data.charts.telemetry_hourly || [], 24);
    const reqCanvas = OB.el('canvas');
    const telCanvas = OB.el('canvas');
    const draw = () => {
      OB.charts.line(reqCanvas, [{ data: reqS.out, color: '#3ecf8e' }], { labels: reqS.labels, offset: 0, x0: 0, x1: 23 });
      OB.charts.line(telCanvas, [{ data: telS.out, color: '#4ba8ff' }], { labels: telS.labels, offset: 0, x0: 0, x1: 23 });
    };

    // storage by bucket bars
    const bucketBars = (data.storage.per_bucket || []).map((b) => ({ label: b.name, value: b.size_bytes, color: '#3ecf8e' }));
    const bucketCanvas = OB.el('canvas');

    // recent activity feed
    const feed = OB.el('div', { class: 'feed' });
    if (!data.recent_activity || data.recent_activity.length === 0) {
      feed.appendChild(OB.ui.empty('No activity yet', 'Actions across the dashboard will appear here.'));
    } else {
      for (const ev of data.recent_activity) {
        feed.appendChild(OB.el('div', { class: 'feed-item' },
          OB.el('div', { class: 'dot' }),
          OB.el('div', null,
            OB.el('div', null, OB.el('b', { class: 'mono', style: 'font-size:11.5px' }, ev.message)),
            ev.meta && Object.keys(ev.meta).length
              ? OB.el('div', { class: 'muted', style: 'font-size:11.5px' }, OB.fmt.val(OB.fmt.json(ev.meta), 90)) : null),
          OB.el('span', { class: 'when' }, OB.fmt.ago(ev.ts))));
      }
    }

    // system status kv
    const db = data.database.stats || {};
    const sys = OB.el('div', { class: 'kv' },
      kv('VERSION', 'v' + data.project.version),
      kv('UPTIME', OB.fmt.ago(data.project.uptime_sec ? new Date(Date.now() - data.project.uptime_sec * 1000).toISOString() : null).replace(' ago', '')),
      kv('RUNTIME', data.system.go_version),
      kv('GOROUTINES', data.system.goroutines),
      kv('HEAP', OB.fmt.bytes((data.system.heap_mb || 0) * 1048576)),
      kv('DATABASE', OB.fmt.bytes(db.size_bytes) + (db.wal_size_bytes ? ' (WAL ' + OB.fmt.bytes(db.wal_size_bytes) + ')' : '')),
      kv('MQTT', data.system.mqtt && data.system.mqtt.enabled ? data.system.mqtt.mode : 'disabled'),
      kv('AVG QUERY', OB.fmt.ms(db.avg_query_ms)));

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('div', null,
        OB.el('h1', null, 'Project Overview'),
        OB.el('div', { class: 'sub' }, data.project.name + ' · healthy and serving'))));
    root.appendChild(statCards);
    root.appendChild(OB.el('div', { class: 'grid cols-2', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' }, OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'API requests'), OB.el('span', { class: 'label right' }, 'last 24h')), OB.el('div', { class: 'chart-box' }, reqCanvas)),
      OB.el('div', { class: 'card' }, OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Telemetry ingested'), OB.el('span', { class: 'label right' }, 'last 24h')), OB.el('div', { class: 'chart-box' }, telCanvas))));
    root.appendChild(OB.el('div', { class: 'grid cols-2', style: 'margin-top:16px' },
      OB.el('div', { class: 'card' }, OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Recent activity'), OB.ui.btn('Logs', { cls: 'sm ghost', icon: 'book', onclick: () => OB.nav('/monitoring/logs') })), feed),
      OB.el('div', { class: 'card' },
        OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Storage by bucket'), OB.ui.btn('Storage', { cls: 'sm ghost', icon: 'storage', onclick: () => OB.nav('/storage') })),
        OB.el('div', { class: 'chart-box' }, bucketCanvas),
        (data.storage.per_bucket || []).slice(0, 5).map((b) =>
          OB.el('div', { class: 'feed-item' },
            OB.el('div', { class: 'dot' }),
            OB.el('div', null, OB.el('b', null, b.name), ' · ' + b.file_count + ' files'),
            OB.el('span', { class: 'when' }, OB.fmt.bytes(b.size_bytes)))),
      ),
      OB.el('div', { class: 'card' }, OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'System status'), OB.ui.btn('Monitoring', { cls: 'sm ghost', icon: 'pulse', onclick: () => OB.nav('/monitoring/health') })), sys)));

    // draw after layout
    requestAnimationFrame(() => { draw(); OB.charts.bars(bucketCanvas, bucketBars.length ? bucketBars : [{ label: '-', value: 0 }]); });
    window.addEventListener('resize', () => { draw(); OB.charts.bars(bucketCanvas, bucketBars); }, { once: true });
  });

  function statCard(icon, label, value, sub, tone) {
    return OB.el('div', { class: 'stat-card' },
      OB.el('div', { style: 'display:flex;align-items:center;gap:9px' },
        OB.el('div', { class: 'stat-icon ' + (tone || '') }, OB.icon(icon)),
        OB.el('span', { class: 'label' }, label)),
      OB.el('div', { class: 'value' }, String(value)),
      OB.el('div', { class: 'muted', style: 'font-size:11.5px' }, sub));
  }
  function kv(k, v) { return [OB.el('div', { class: 'k' }, k), OB.el('div', { class: 'v' }, v)]; }
});
