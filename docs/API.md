# OpenBase API Reference

Base URL: `http://localhost:8080` (adjust to your deployment).

- **User access token** → `Authorization: Bearer <access_token>`
- **API key** → `apikey: obk_…` (or `?apikey=…`)
- **Device token** → `Authorization: Bearer obd_…` (or `X-Device-Token: obd_…`)
- **WebSocket clients** may pass any of these as `?token=…` (browsers cannot
  set headers on WebSockets)

Errors always return:

```json
{ "error": { "code": "not_found", "message": "table not found" } }
```

Rate limiting: 200 req/s per IP (burst 400); stricter on auth endpoints
(5/s, burst 15). Exceeded requests get `429` with `Retry-After`.

---

## 1. First-run setup

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/setup/status` | `{needs_setup, version, project}` |
| `POST` | `/api/setup` | `{project_name, admin_email, admin_password}` → access tokens + anon & service keys (shown once) |

## 2. Authentication

| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | `{email, password, metadata?}` | Password ≥ 8 chars. Returns the user and a verification link (no SMTP configured). |
| `POST` | `/api/auth/login` | `{email, password}` | → `{access_token, refresh_token, user}` |
| `POST` | `/api/auth/refresh` | `{refresh_token}` | Rotates the refresh token; the old one is invalidated. |
| `POST` | `/api/auth/logout` | `{refresh_token}` | Revokes the session. |
| `GET` | `/api/auth/me` | — | Current user (user token). |
| `PUT` | `/api/auth/me` | `{current_password, new_password?, metadata?}` | Change own password/metadata. |
| `POST` | `/api/auth/verify-email` | `{token}` | Marks the email verified. |
| `POST` | `/api/auth/reset-password-request` | `{email}` | Generates a reset link (emailed via SMTP or logged for admins). |
| `POST` | `/api/auth/reset-password` | `{token, new_password}` | Applies the reset, revokes sessions. |

## 3. Data API (auto-generated, policy-enforced)

For every non-internal table with REST enabled (see Database → Tables):

```
GET    /api/data/{table}                      list rows
GET    /api/data/{table}/{id}                 fetch one row
POST   /api/data/{table}                      insert (returns 201)
PATCH  /api/data/{table}/{id}                 partial update
DELETE /api/data/{table}/{id}                 delete
```

All five are also available under `/api/v1/data/…` (API versioning).

### Query parameters (`GET` list)

| Param | Example | Description |
| --- | --- | --- |
| `select` | `select=name,temperature` | Field selection |
| filter | `temperature=gt.30`, `name=like.%25sensor%25`, `status=in.online,offline`, `deleted_at=is.null` | Operators: `eq, neq, gt, gte, lt, lte, like, in, is` |
| `order` | `order=created_at.desc,name` | Multi-column sort |
| `limit` / `offset` | `limit=20&offset=40` | Pagination (max 1000) |
| `count` | `count=exact` | Include `total` in the response |

Responses: `{ "records": [ … ] }` (plus `"total"` with `count=exact`).

### Row-level policies

Access for non-admin roles requires a policy (Authentication → Policies):

```json
{
  "name": "own rows",
  "table": "notes",
  "action": "read | create | update | delete | *",
  "allow_roles": ["authenticated"],
  "condition": { "field": "owner_id", "op": "eq", "value": "$user.id" }
}
```

Roles: `superadmin`, `admin` (dashboard + everything), `developer`
(dashboard, schema & SQL, no user/key/settings management), `authenticated`,
`anonymous`, `service` (bypasses policies — server-side only) and custom
roles. Admins and service keys bypass policies. All other roles are subject
to them; without a matching policy the data API answers `403`.

## 4. Storage

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/storage/buckets` | List buckets with usage (auth) |
| `POST` | `/api/storage/buckets` | `{name, public, mime_types?, max_size?}` (admin) |
| `PATCH` / `DELETE` | `/api/storage/buckets/{id}` | Update / delete (admin) |
| `POST` | `/api/storage/upload?bucket=NAME&folder=PATH` | Multipart field `file` or raw body with `X-File-Name` (auth). Max size from settings; HTML rejected. |
| `POST` | `/api/storage/upload/init` | `{bucket, name, mime, expected_size}` → `{upload_id}` (resumable) |
| `PUT` | `/api/storage/upload/{upload_id}?offset=N` | Append one chunk at the returned offset |
| `POST` | `/api/storage/upload/{upload_id}/complete` | `{folder?}` → the file record |
| `GET` | `/api/storage/download/{file_id}` | Public buckets: anonymous OK. Private: owner/admin/service or `?token=…` signed link. `&dl=1` forces download. |
| `GET` | `/api/storage/sign/{file_id}?expires=3600` | Signed URL (max 7 days) |
| `GET` | `/api/storage/files` | `?bucket=&folder=&search=&limit=&offset=` |
| `PATCH` | `/api/storage/files/{id}` | `{name, folder}` rename/move |
| `DELETE` | `/api/storage/files/{id}` | Owner or admin |
| `GET` | `/api/storage/stats` | Usage per bucket |

## 5. Realtime

**`GET /api/realtime`** — WebSocket. JSON text frames:

```jsonc
// client → server
{ "type": "subscribe",   "channel": "table:sensors" }
{ "type": "unsubscribe", "channel": "table:sensors" }
{ "type": "broadcast",   "channel": "broadcast:chat", "message": { … } }
{ "type": "ping" }

// server → client
{ "type": "subscribed", "channel": "table:sensors" }
{ "type": "event", "channel": "table:sensors", "event": "insert", "data": { …record } }
{ "type": "pong" }
{ "type": "error", "message": "no read policy for table sensors" }
```

Channels: `table:{name}` (policy-checked), `telemetry:{device_id}`,
`devices`, `commands:{device_id}`, `broadcast:{anything}` (authenticated).
Events on tables: `insert`, `update`, `delete`, `sql` (batch from the SQL
editor). The browser client in `examples/javascript` reconnects
automatically.

**`GET /api/realtime/stats`** — connections, channels, events (dashboard roles).

## 6. IoT

### Devices (dashboard roles: admin/developer)

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/iot/devices` | `?status=&group=&search=&limit=&offset=` |
| `POST` | `/api/iot/devices` | `{device_id, name, group_id?, metadata?}` → token shown once |
| `GET` / `PATCH` / `DELETE` | `/api/iot/devices/{idOrDeviceId}` | Read / update (name, group_id, metadata, enabled) / delete |
| `POST` | `/api/iot/devices/{id}/token` | Regenerate the device token (admin) |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/iot/groups` | Device groups |

### Telemetry (device token)

```
POST /api/iot/telemetry           { …metrics }            → 202
POST /api/iot/telemetry/batch     [ {…}, {…} ] (max 100)  → 202 {accepted}
POST /api/iot/heartbeat           —                       → 200
```

`device_id` in the body must match the authenticated device (or be omitted).

### Telemetry queries (dashboard roles or the device itself)

```
GET /api/iot/telemetry/{device_id}?from=ISO&to=ISO&limit=500&order=desc
GET /api/iot/telemetry/{device_id}?interval=15m&metrics=temperature,humidity   (aggregated AVG)
GET /api/iot/telemetry/{device_id}/metrics           discovered metric keys
GET /api/iot/telemetry/{device_id}?format=csv        CSV download
```

Intervals: `1m, 5m, 15m, 1h, 6h, 1d`. Retention is configurable
(`iot.telemetry_retention_days`).

### Commands

```
POST /api/iot/commands            {device_id, command, payload?, timeout_secs?}   (dashboard)
GET  /api/iot/commands             ?device_id=&status=&limit=&offset=            (dashboard)
GET  /api/iot/commands/{id}                                                       (dashboard)
POST /api/iot/commands/{id}/ack    {status: success|failed, response?, message?}  (device)
```

Delivery order: live WebSocket push → MQTT → polling. Unacknowledged commands
expire (`timeout` status).

### Device WebSocket

`GET /api/iot/ws?token=obd_…`

```jsonc
// server → device
{ "type": "command", "id": "cmd_…", "command": "reboot", "payload": { … } }
{ "type": "welcome", "device_id": "…" }
{ "type": "heartbeat_ack" }

// device → server
{ "type": "telemetry", "data": { "temperature": 22.5 } }
{ "type": "heartbeat" }
{ "type": "ack", "command_id": "cmd_…", "status": "success", "response": { … } }
```

Pending commands are re-pushed after reconnect.

### Alerts

| Method | Path | Notes |
| --- | --- | --- |
| `GET` / `POST` / `DELETE` | `/api/iot/alert-rules` | `{name, device_id?, metric, operator: gt|gte|lt|lte|eq, threshold}` |
| `GET` | `/api/iot/alerts` | `?acknowledged=false&limit=` |
| `POST` | `/api/iot/alerts/{id}/ack` | Acknowledge |

Firing rules create alerts (5-minute dedup per rule+device), publish
realtime events and trigger `iot.threshold_exceeded` webhooks.

### MQTT

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/iot/mqtt` | Status + live broker stats |
| `PUT` | `/api/iot/mqtt` | Update configuration (applies immediately) |
| `POST` | `/api/iot/mqtt/restart` | Restart the MQTT subsystem |
| `POST` | `/api/iot/mqtt/test` | Connectivity test |

Topics (prefix configurable): `<prefix>/devices/{device_id}/telemetry`
(device → server, ingested), `<prefix>/devices/{device_id}/commands`
(server → device). Broker credentials: MQTT username = `device_id`,
password = device token. Devices may only publish under their own id.

## 7. Database administration (dashboard roles)

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/tables` | Schema explorer with row counts, policies, REST state |
| `POST` | `/api/tables` | Structured create: `{name, columns[], description?, public_read?}` |
| `GET` | `/api/tables/{t}` | Columns, indexes, foreign keys, policies, endpoints |
| `PATCH` | `/api/tables/{t}` | `{rename?, rest_enabled?, description?}` |
| `DELETE` | `/api/tables/{t}` | Drop table + settings + policies |
| `POST` | `/api/tables/{t}/columns` | `{name, type, nullable, default?}` |
| `DELETE` | `/api/tables/{t}/columns/{col}` | Drop column (SQLite ≥ 3.35) |
| `GET` | `/api/admin/tables/{t}/rows` | Browse rows (query params as the data API) |
| `POST` / `PATCH` / `DELETE` | `/api/admin/tables/{t}/rows[/{id}]` | Row editor operations (emit realtime events) |
| `GET` | `/api/admin/tables/{t}/export?format=csv\|json` | Export |
| `POST` | `/api/admin/tables/{t}/import?format=csv\|json` | `{format, data}` or multipart `file` |
| `POST` | `/api/sql` | `{sql}` — multi-statement batch, all-or-nothing transaction |
| `GET` | `/api/sql/history` · `GET/POST/DELETE /api/sql/saved[/{id}]` | History & saved queries |
| `GET` | `/api/admin/relationships` | Foreign-key graph |
| `GET` / `POST` | `/api/admin/migrations` | List / apply named migrations (transactional) |
| `GET` | `/api/admin/db/stats` | Sizes, pages, WAL, connection & query stats |
| `POST` | `/api/admin/db/integrity-check` | `?quick=1` for fast check |

### Backups

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/admin/backups` | Snapshots (VACUUM INTO) |
| `POST` | `/api/admin/backups` | Create snapshot |
| `POST` | `/api/admin/backups/{name}/restore` | Verified restore (admin) |
| `DELETE` | `/api/admin/backups/{name}` | Delete |
| `GET` | `/api/admin/backups/{name}/download` | Download |

## 8. Users, sessions, keys, roles & policies

| Method | Path | Notes |
| --- | --- | --- |
| `GET` / `POST` | `/api/admin/users` | List/search, create (admin) |
| `GET` / `PATCH` / `DELETE` | `/api/admin/users/{id}` | Manage (superadmin rules for superadmins) |
| `POST` | `/api/admin/users/{id}/revoke-sessions` | Force sign-out |
| `GET` | `/api/admin/sessions` · `DELETE /api/admin/sessions/{id}` | Session audit |
| `GET` / `POST` | `/api/admin/keys` | Keys are shown exactly once at creation |
| `PATCH` / `DELETE` | `/api/admin/keys/{id}` | Disable/enable, revoke |
| `GET` / `POST` | `/api/admin/roles` · `DELETE /api/admin/roles/{name}` | Built-in + custom roles |
| `GET` / `POST` | `/api/admin/policies` · `DELETE /api/admin/policies/{id}` | Row-level policies |

## 9. Automation

### Webhooks

| Method | Path | Notes |
| --- | --- | --- |
| `GET` / `POST` | `/api/admin/webhooks` | `{name, url, events[], secret?, headers?}` |
| `PATCH` / `DELETE` | `/api/admin/webhooks/{id}` | Enable/disable/update, delete |
| `POST` | `/api/admin/webhooks/{id}/test` | Synchronous test delivery |
| `GET` | `/api/admin/webhooks/{id}/deliveries` | History |

Deliveries: `POST <url>` with `X-OpenBase-Event`, `X-OpenBase-Signature:
sha256=HMAC(secret, body)` and `{event, timestamp, data}`. Failed deliveries
retry up to 3 times with backoff. Subscribable events: `user.created`,
`record.inserted/updated/deleted` (also `record.*`), `storage.file_uploaded`,
`iot.device_registered/connected/disconnected`, `iot.threshold_exceeded`,
`iot.command_acked`, plus `*` or trailing-`*` patterns.

### Scheduled jobs

| Method | Path | Notes |
| --- | --- | --- |
| `GET` / `POST` | `/api/admin/jobs` | `{name, kind: sql\|http\|backup, interval_sec? (≥10), run_at?, payload, enabled}` |
| `PATCH` / `DELETE` | `/api/admin/jobs/{id}` | Pause/resume/update, delete |
| `POST` | `/api/admin/jobs/{id}/run` | Run now, returns the outcome |
| `GET` | `/api/admin/jobs/{id}/runs` | Run history |
| `GET` | `/api/admin/background-tasks` | System maintenance tasks & health |

## 10. Monitoring & settings

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/admin/overview` | Aggregated dashboard metrics & timeseries |
| `GET` | `/api/admin/health` | Runtime, database, realtime, MQTT |
| `GET` | `/api/admin/logs` | `?level=&source=&search=&limit=&offset=`; `?security=1` for security events |
| `GET` | `/api/admin/request-logs` | API request log |
| `GET` / `PUT` | `/api/admin/settings` | Project settings (secrets masked) |
| `GET` | `/api/openapi.json` | OpenAPI 3.0 spec of the live API |
| `GET` | `/health` | Public liveness probe |
