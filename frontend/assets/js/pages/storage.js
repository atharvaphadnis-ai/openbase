/* Storage — buckets, file browser, uploads, previews, signed URLs, analytics. */
'use strict';

OB.addRoute('/storage', async function (root) {
  await OB.load(root, async () => {
    let currentBucket = null;
    let currentFolder = '';
    let search = '';
    const stats = await OB.api('GET', '/api/storage/stats');
    const bucketList = OB.el('div', { class: 'grid cols-4', style: 'margin-bottom:16px' });

    function renderBuckets() {
      OB.clear(bucketList);
      for (const b of stats.per_bucket || []) {
        bucketList.appendChild(OB.el('div', {
          class: 'stat-card', style: 'cursor:pointer' + (currentBucket === b.name ? ';border-color:var(--accent-border)' : ''),
          onclick: () => { currentBucket = currentBucket === b.name ? null : b.name; currentFolder = ''; renderFiles(); renderBuckets(); },
        },
          OB.el('div', { style: 'display:flex;align-items:center;gap:9px' },
            OB.el('div', { class: 'stat-icon' }, OB.icon('storage')),
            OB.el('span', { class: 'label' }, b.name),
            b.public ? OB.ui.badge('public', 'green') : OB.ui.badge('private', 'amber')),
          OB.el('div', { class: 'value' }, b.file_count + ' ', OB.el('small', null, 'files')),
          OB.el('div', { class: 'muted', style: 'font-size:11.5px' }, OB.fmt.bytes(b.size_bytes))));
      }
    }

    const filesBox = OB.el('div');
    async function renderFiles() {
      OB.clear(filesBox);
      const qs = new URLSearchParams({ limit: '100', ...(currentBucket ? { bucket: currentBucket } : {}), ...(currentFolder ? { folder: currentFolder } : {}), ...(search ? { search } : {}) });
      const data = await OB.api('GET', '/api/storage/files?' + qs.toString());
      const folders = currentBucket ? await OB.api('GET', '/api/storage/folders?bucket=' + encodeURIComponent(currentBucket)) : { folders: [] };
      const filesEl = OB.ui.table({
        columns: [
          { key: 'name', label: 'File', render: (f) => OB.el('div', { style: 'display:flex;align-items:center;gap:9px' },
            previewThumb(f), OB.el('span', null, f.folder ? f.folder + '/' + f.name : f.name)) },
          { key: 'bucket', label: 'Bucket', render: (f) => OB.ui.badge(f.bucket, '') },
          { key: 'mime', label: 'Type', render: (f) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, OB.fmt.val(f.mime, 26)) },
          { key: 'size', label: 'Size', num: true, render: (f) => OB.el('span', { class: 'muted' }, OB.fmt.bytes(f.size)) },
          { key: 'created_at', label: 'Uploaded', render: (f) => OB.el('span', { class: 'muted' }, OB.fmt.ago(f.created_at)) },
        ],
        rows: data.files,
        actions: (f) => [
          OB.ui.btn('', { cls: 'ghost sm', icon: 'external', title: 'Open', onclick: () => filePreview(f) }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'link', title: 'Signed link', onclick: async () => {
            const r = await OB.api('GET', '/api/storage/sign/' + f.id + '?expires=3600');
            const modal = OB.ui.modal({ title: 'Signed download link', body: OB.el('div', { class: 'detail-list' },
              OB.el('div', { class: 'row' }, OB.el('div', { class: 'k' }, 'URL'), OB.el('div', { class: 'v' }, OB.ui.copyChip(location.origin + r.url))),
              OB.el('div', { class: 'row' }, OB.el('div', { class: 'k' }, 'Expires'), OB.el('div', { class: 'v' }, r.expires_at))) });
          } }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'edit', title: 'Rename / move', onclick: () => renameFile(f) }),
          OB.ui.btn('', { cls: 'ghost sm', icon: 'trash', onclick: () => OB.ui.confirm('Delete ' + f.name + '?', 'The file and its metadata are removed permanently.', async () => {
            try { await OB.api('DELETE', '/api/storage/files/' + f.id); OB.toast('File deleted'); renderFiles(); } catch (e) { OB.toast(e.message, 'error'); }
          }) }),
        ],
        emptyTitle: currentBucket ? 'No files in this bucket' : 'No files yet',
        emptyDesc: 'Upload files via the dashboard or POST /api/storage/upload.',
      });
      filesBox.appendChild(filesEl.el);
    }

    function previewThumb(f) {
      if ((f.mime || '').startsWith('image/')) {
        return OB.el('img', { src: '/api/storage/download/' + f.id, style: 'width:26px;height:26px;object-fit:cover;border-radius:4px' });
      }
      return OB.el('div', { class: 'stat-icon', style: 'width:26px;height:26px;flex:0 0 26px' }, OB.icon('file', 13));
    }

    function filePreview(f) {
      const url = '/api/storage/download/' + f.id;
      let body;
      if ((f.mime || '').startsWith('image/')) body = OB.el('img', { src: url, class: 'preview' });
      else if ((f.mime || '').startsWith('video/')) body = OB.el('video', { src: url, controls: true, style: 'width:100%;border-radius:8px' });
      else if ((f.mime || '').startsWith('audio/')) body = OB.el('audio', { src: url, controls: true, style: 'width:100%' });
      else if (f.mime === 'application/pdf') body = OB.el('iframe', { src: url, style: 'width:100%;height:380px;border:none;border-radius:6px' });
      else body = OB.el('div', { class: 'code-block', style: 'max-height:300px' }, 'preview not available for ' + f.mime);
      OB.ui.modal({ title: f.name, wide: true,
        body: OB.el('div', null, body, OB.el('div', { style: 'display:flex;gap:8px;margin-top:12px' },
          OB.ui.btn('Open raw', { icon: 'external', onclick: () => window.open(url, '_blank') }),
          OB.ui.copyChip(location.origin + url))),
        footer: null });
    }

    function renameFile(f) {
      const name = OB.el('input', { type: 'text', value: f.name });
      const folder = OB.el('input', { type: 'text', value: f.folder || '' });
      const modal = OB.ui.modal({ title: 'Rename / move ' + f.name, body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'File name'), name),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Folder path'), folder)),
        footer: [OB.ui.btn('Save', { cls: 'primary', icon: 'check', onclick: async () => {
          try { await OB.api('PATCH', '/api/storage/files/' + f.id, { name: name.value, folder: folder.value }); OB.toast('Renamed'); modal.close(); renderFiles(); } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    function uploadModal() {
      const bucket = OB.el('select', null, ...(stats.per_bucket || []).map((b) => OB.el('option', { value: b.name }, b.name)));
      if (!(stats.per_bucket || []).length) {
        OB.toast('Create a bucket first', 'error');
        return;
      }
      const folder = OB.el('input', { type: 'text', placeholder: 'optional folder path' });
      const file = OB.el('input', { type: 'file' });
      const modal = OB.ui.modal({ title: 'Upload file', body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Bucket'), bucket),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Folder'), folder),
        OB.el('div', { class: 'field' }, OB.el('label', null, 'File'), file)),
        footer: [OB.ui.btn('Upload', { cls: 'primary', icon: 'upload', onclick: async () => {
          if (!file.files[0]) return OB.toast('Choose a file', 'error');
          const fd = new FormData();
          fd.append('file', file.files[0]);
          try {
            const res = await OB.api('POST', '/api/storage/upload?bucket=' + encodeURIComponent(bucket.value) + '&folder=' + encodeURIComponent(folder.value), fd);
            OB.toast('Uploaded ' + res.name); modal.close(); renderFiles();
          } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    function createBucket() {
      const name = OB.el('input', { type: 'text', placeholder: 'avatars' });
      const pub = OB.el('input', { type: 'checkbox' });
      const modal = OB.ui.modal({ title: 'Create bucket', body: OB.el('div', { class: 'form-grid' },
        OB.el('div', { class: 'field' }, OB.el('label', null, 'Name'), name, OB.el('div', { class: 'hint' }, 'lowercase letters, digits and dashes')),
        OB.el('label', { class: 'checkbox' }, pub, 'Public (files downloadable without authentication)')),
        footer: [OB.ui.btn('Create', { cls: 'primary', icon: 'plus', onclick: async () => {
          try { await OB.api('POST', '/api/storage/buckets', { name: name.value, public: pub.checked }); OB.toast('Bucket created'); modal.close(); OB.renderRoute(); } catch (e) { OB.toast(e.message, 'error'); }
        } })] });
    }

    const searchInput = OB.el('input', { type: 'search', placeholder: 'Search files…', oninput: () => { search = searchInput.value; renderFiles(); } });
    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Storage'),
      OB.el('span', { class: 'sub' }, stats.buckets + ' bucket(s) · ' + stats.files + ' files · ' + OB.fmt.bytes(stats.bytes)),
      OB.el('div', { class: 'page-actions' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:170px' }, OB.icon('search'), searchInput),
        OB.ui.btn('Create bucket', { icon: 'plus', onclick: createBucket }),
        OB.ui.btn('Upload file', { cls: 'primary', icon: 'upload', onclick: uploadModal }))));
    renderBuckets();
    root.appendChild(bucketList);
    root.appendChild(filesBox);
    renderFiles();
  });
});

/* ============================ REALTIME ============================ */
OB.addRoute('/realtime', async function (root) {
  await OB.load(root, async () => {
    const stats = await OB.api('GET', '/api/realtime/stats');
    const consoleBox = OB.el('div', { class: 'console', id: 'rt-console' });
    let logCount = 0;
    const log = (line, cls = '') => {
      if (logCount++ > 300) { consoleBox.removeChild(consoleBox.firstChild); }
      const div = OB.el('div', { class: cls }, OB.el('span', { class: 'ts' }, new Date().toLocaleTimeString()), line);
      consoleBox.appendChild(div);
      consoleBox.scrollTop = consoleBox.scrollHeight;
    };

    // live stats card, refreshed by subscriptions
    const connsEl = OB.el('div', { class: 'grid cols-3', style: 'margin-bottom:16px' });
    const renderStats = (st) => {
      OB.clear(connsEl);
      connsEl.append(
        statCard('bolt', 'Connections', st.connections),
        statCard('link', 'Channels', (st.channels || []).length),
        statCard('pulse', 'Events sent', st.events_sent));
    };
    function statCard(icon, label, value) {
      return OB.el('div', { class: 'stat-card' },
        OB.el('div', { style: 'display:flex;align-items:center;gap:9px' }, OB.el('div', { class: 'stat-icon' }, OB.icon(icon)), OB.el('span', { class: 'label' }, label)),
        OB.el('div', { class: 'value' }, String(value)));
    }
    renderStats(stats);

    // subscribe form
    const channelInput = OB.el('input', { type: 'text', placeholder: 'table:sensors' });
    const unsubscribes = {};
    const channelsBox = OB.el('div', { style: 'display:flex;flex-wrap:wrap;gap:8px;margin-top:10px' });
    const refreshChannels = () => {
      OB.clear(channelsBox);
      for (const ch of Object.keys(unsubscribes)) {
        channelsBox.appendChild(OB.el('span', { class: 'folder-chip active' }, ch, OB.el('button', { style: 'background:none;border:none;color:var(--danger);cursor:pointer', onclick: () => { unsubscribes[ch](); delete unsubscribes[ch]; refreshChannels(); log('unsubscribed from ' + ch) } }, '×')));
      }
    };
    OB.realtime.connect();

    root.appendChild(OB.el('div', { class: 'page-head' },
      OB.el('h1', null, 'Realtime'),
      OB.el('span', { class: 'sub' }, 'WebSocket channels: tables, telemetry, devices, commands, broadcasts'),
      OB.el('div', { class: 'page-actions' }, OB.ui.btn('Stats refresh', { icon: 'refresh', onclick: async () => renderStats(await OB.api('GET', '/api/realtime/stats')) }))));
    root.appendChild(connsEl);

    root.appendChild(OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Try it live'),
        OB.el('span', { class: 'sub' }, 'subscribe and watch events stream in without refreshing')),
      OB.el('div', { style: 'display:flex;gap:8px;flex-wrap:wrap' },
        OB.el('div', { class: 'topbar-search', style: 'min-width:220px;flex:1' }, OB.icon('bolt'), channelInput),
        OB.ui.btn('Subscribe', { cls: 'primary', icon: 'plus', onclick: () => {
          const ch = channelInput.value.trim();
          if (!ch || unsubscribes[ch]) return;
          unsubscribes[ch] = OB.realtime.subscribe(ch, (msg) => {
            log(ch + ' · ' + msg.event + ' · ' + OB.fmt.val(OB.fmt.json(msg.data), 100), 'line-out');
            OB.api('GET', '/api/realtime/stats').then(renderStats).catch(() => {});
          });
          refreshChannels();
          log('subscribed to ' + ch, 'line-in');
        } }),
        ...['table:sensors', 'devices', 'telemetry:neoguard_001'].map((sample) =>
          OB.ui.btn(sample, { cls: 'sm ghost', onclick: () => { channelInput.value = sample; } }))),
      channelsBox,
      OB.el('div', { style: 'height:12px' }),
      consoleBox));

    // existing connections + channels table
    root.appendChild(OB.el('div', { class: 'card', style: 'margin-top:16px' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Channels')),
      OB.ui.table({
        columns: [
          { key: 'name', label: 'Channel', render: (c) => OB.el('span', { class: 'mono' }, c.name) },
          { key: 'subscribers', label: 'Subscribers', num: true },
        ],
        rows: stats.channels || [],
        emptyTitle: 'No active channels', emptyDesc: 'Channels appear when clients subscribe.',
      }).el));
    root.appendChild(OB.el('div', { class: 'card' },
      OB.el('div', { class: 'card-head' }, OB.el('h2', null, 'Connections')),
      OB.ui.table({
        columns: [
          { key: 'id', label: 'Client', render: (c) => OB.el('span', { class: 'mono muted' }, c.id) },
          { key: 'identity', label: 'Identity' },
          { key: 'remote', label: 'Remote', render: (c) => OB.el('span', { class: 'mono muted' }, c.remote) },
          { key: 'channels', label: 'Channels', render: (c) => OB.el('span', { class: 'muted mono', style: 'font-size:11px' }, (c.channels || []).join(', ') || '—') },
          { key: 'connected_at', label: 'Connected', render: (c) => OB.el('span', { class: 'muted' }, OB.fmt.ago(c.connected_at)) },
        ],
        rows: stats.clients || [],
        emptyTitle: 'No connections', emptyDesc: 'Open a dashboard page or connect from a client SDK.',
      }).el));

    // unsubscribe all when leaving the page
    const cleanup = () => { for (const ch of Object.keys(unsubscribes)) unsubscribes[ch](); };
    window.addEventListener('hashchange', cleanup, { once: true });
  });
});
