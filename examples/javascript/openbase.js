/**
 * OpenBase JavaScript client (browser)
 * =====================================
 *
 * A ~120-line client covering auth, the generated data API, realtime
 * subscriptions with auto-reconnect, storage and IoT. Standard APIs only —
 * works in every modern browser and in Node 18+.
 *
 * Open client.html in the same folder for a live demo page.
 */
'use strict';

class OpenBase {
  constructor({ host = '', anonKey = null } = {}) {
    this.host = host.replace(/\/$/, '');   // '' = same origin
    this.anonKey = anonKey;
    this.accessToken = null;
    this.refreshToken = null;
    this._ws = null;
    this._channels = new Map();
    this._wsRetry = 0;
  }

  /* ------------------------------------------------------------- core */
  async _fetch(method, path, body, extraHeaders = {}) {
    const headers = { ...extraHeaders };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (this.anonKey) headers['apikey'] = this.anonKey;
    if (this.accessToken) headers['Authorization'] = 'Bearer ' + this.accessToken;

    const resp = await fetch(this.host + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    const ct = resp.headers.get('content-type') || '';
    if (ct.includes('json')) data = await resp.json();
    else data = await resp.arrayBuffer();
    if (!resp.ok) {
      const err = new Error((data && data.error && data.error.message) || ('HTTP ' + resp.status));
      err.status = resp.status;
      err.code = data && data.error && data.error.code;
      throw err;
    }
    return data;
  }

  /* ------------------------------------------------------------- auth */
  async register(email, password, metadata) {
    return this._fetch('POST', '/api/auth/register', { email, password, metadata });
  }
  async login(email, password) {
    const data = await this._fetch('POST', '/api/auth/login', { email, password });
    this.accessToken = data.access_token;
    this.refreshToken = data.refresh_token;
    return data;
  }
  async refresh() {
    const data = await this._fetch('POST', '/api/auth/refresh', { refresh_token: this.refreshToken });
    this.accessToken = data.access_token;
    this.refreshToken = data.refresh_token;
    return data;
  }
  async logout() {
    try { await this._fetch('POST', '/api/auth/logout', { refresh_token: this.refreshToken }); } catch {}
    this.accessToken = this.refreshToken = null;
    this._ws = null;
  }
  me() { return this._fetch('GET', '/api/auth/me'); }

  /* --------------------------------------------------------- data API */
  select(table, { select, order, limit, offset, ...filters } = {}) {
    const params = new URLSearchParams();
    if (select) params.set('select', select);
    if (order) params.set('order', order);
    if (limit) params.set('limit', limit);
    if (offset) params.set('offset', offset);
    for (const [k, v] of Object.entries(filters)) params.set(k, v);  // e.g. temperature: 'gt.30'
    const qs = params.toString();
    return this._fetch('GET', `/api/data/${table}${qs ? '?' + qs : ''}`);
  }
  insert(table, record) { return this._fetch('POST', `/api/data/${table}`, record); }
  update(table, id, patch) { return this._fetch('PATCH', `/api/data/${table}/${id}`, patch); }
  remove(table, id) { return this._fetch('DELETE', `/api/data/${table}/${id}`); }

  /* ---------------------------------------------------------- storage */
  async upload(bucket, file, folder = '') {
    const fd = new FormData();
    fd.append('file', file, file.name);
    const resp = await fetch(
      `${this.host}/api/storage/upload?bucket=${encodeURIComponent(bucket)}&folder=${encodeURIComponent(folder)}`,
      { method: 'POST', headers: { ...(this.accessToken ? { Authorization: 'Bearer ' + this.accessToken } : {}) }, body: fd },
    );
    if (!resp.ok) throw new Error('upload failed: ' + resp.status);
    return resp.json();
  }
  downloadUrl(fileId, signedToken) {
    return `${this.host}/api/storage/download/${fileId}${signedToken ? '?token=' + encodeURIComponent(signedToken) : ''}`;
  }
  signUrl(fileId, expires = 3600) {
    return this._fetch('GET', `/api/storage/sign/${fileId}?expires=${expires}`);
  }

  /* ---------------------------------------------------------- realtime */
  /**
   * Subscribe to a channel: 'table:sensors', 'telemetry:my_device',
   * 'devices', 'commands:my_device' or 'broadcast:mytopic'.
   * Returns an unsubscribe function. Reconnects automatically.
   */
  subscribe(channel, onEvent) {
    if (!this._channels.has(channel)) this._channels.set(channel, []);
    this._channels.get(channel).push(onEvent);
    this._connectWS();
    this._sendWS({ type: 'subscribe', channel });
    return () => {
      const list = this._channels.get(channel) || [];
      this._channels.set(channel, list.filter((f) => f !== onEvent));
      if (!this._channels.get(channel).length) {
        this._channels.delete(channel);
        this._sendWS({ type: 'unsubscribe', channel });
      }
    };
  }
  broadcast(channel, message) {
    this._sendWS({ type: 'broadcast', channel, message });
  }
  _connectWS() {
    if (this._ws && (this._ws.readyState === 0 || this._ws.readyState === 1)) return;
    const proto = (this.host || location.origin).startsWith('https') ? 'wss' : 'ws';
    const base = this.host || (location.origin + '');
    const url = `${proto}://${base.replace(/^https?:\/\//, '')}/api/realtime` +
      (this.accessToken ? `?token=${encodeURIComponent(this.accessToken)}` : '');
    this._ws = new WebSocket(url);
    this._ws.onopen = () => {
      this._wsRetry = 0;
      for (const ch of this._channels.keys()) this._sendWS({ type: 'subscribe', channel: ch });
    };
    this._ws.onmessage = (e) => {
      let msg; try { msg = JSON.parse(e.data); } catch { return; }
      if (msg.type === 'event') {
        for (const cb of this._channels.get(msg.channel) || []) cb(msg);
      }
    };
    this._ws.onclose = () => {
      const wait = Math.min(1000 * 2 ** this._wsRetry++, 15000);
      setTimeout(() => this._connectWS(), wait);
    };
  }
  _sendWS(obj) {
    if (this._ws && this._ws.readyState === 1) this._ws.send(JSON.stringify(obj));
  }

  /* --------------------------------------------------------------- IoT */
  deviceTelemetry(deviceToken, metrics) {
    return fetch(`${this.host}/api/iot/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + deviceToken },
      body: JSON.stringify(metrics),
    });
  }
  sendCommand(deviceId, command, payload) {
    return this._fetch('POST', '/api/iot/commands', { device_id: deviceId, command, payload });
  }
  telemetry(deviceId, params = {}) {
    const qs = new URLSearchParams(params).toString();
    return this._fetch('GET', `/api/iot/telemetry/${deviceId}${qs ? '?' + qs : ''}`);
  }
}

// Usage (see client.html for a live demo):
//   const ob = new OpenBase({ anonKey: 'obk_…' });
//   await ob.login('user@example.com', 'password');
//   await ob.insert('sensors', { name: 'browser', temperature: 22 });
//   ob.subscribe('table:sensors', (msg) => console.log('change:', msg.event, msg.data));
//   await ob.upload('media', fileInput.files[0], 'photos');
if (typeof window !== 'undefined') window.OpenBase = OpenBase;
if (typeof module !== 'undefined') module.exports = OpenBase;
