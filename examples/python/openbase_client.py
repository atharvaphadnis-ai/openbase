#!/usr/bin/env python3
"""
OpenBase Python client (management side)
========================================

Shows how to use OpenBase from a server or script: auth, the generated data
API, row-level policies in practice, storage, IoT telemetry queries,
commands and realtime subscriptions (via the example WebSocket protocol).

Standard library only — copy any part into your project.

    python3 openbase_client.py --host http://localhost:8080
"""

import argparse
import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request


class OpenBase:
    def __init__(self, host, anon_key=None, service_key=None):
        self.host = host.rstrip("/")
        self.anon_key = anon_key
        self.service_key = service_key
        self.access_token = None
        self.refresh_token = None

    # ------------------------------------------------------------ plumbing
    def request(self, method, path, body=None, token=None, apikey=None,
                device_token=None, headers=None, raw=False):
        url = self.host + path
        data = None
        hdrs = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        auth = token or self.access_token
        if auth:
            hdrs["Authorization"] = f"Bearer {auth}"
        if device_token:
            hdrs["Authorization"] = f"Bearer {device_token}"
        if apikey or self.anon_key:
            hdrs["apikey"] = apikey or self.anon_key
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                payload = resp.read()
                return resp.status, (payload if raw else json.loads(payload or b"null"))
        except urllib.error.HTTPError as e:
            payload = e.read()
            try:
                return e.code, json.loads(payload)
            except json.JSONDecodeError:
                return e.code, payload.decode(errors="replace")

    # ---------------------------------------------------------------- auth
    def register(self, email, password):
        return self.request("POST", "/api/auth/register", {"email": email, "password": password})

    def login(self, email, password):
        status, data = self.request("POST", "/api/auth/login", {"email": email, "password": password})
        if status == 200:
            self.access_token = data["access_token"]
            self.refresh_token = data["refresh_token"]
        return status, data

    def refresh(self):
        status, data = self.request("POST", "/api/auth/refresh", {"refresh_token": self.refresh_token})
        if status == 200:
            self.access_token = data["access_token"]
            self.refresh_token = data["refresh_token"]
        return status, data

    def me(self):
        return self.request("GET", "/api/auth/me")

    # ------------------------------------------------------------ data API
    def select(self, table, select=None, order=None, limit=None, offset=None, **filters):
        """GET /api/data/{table}. Filters: temperature=gt.30 style via kwargs
           (write as temperature='gt.30')."""
        params = {}
        if select:
            params["select"] = select
        if order:
            params["order"] = order
        if limit:
            params["limit"] = str(limit)
        if offset:
            params["offset"] = str(offset)
        params.update(filters)
        qs = ("?" + urllib.parse.urlencode(params)) if params else ""
        return self.request("GET", f"/api/data/{table}{qs}")

    def insert(self, table, record, device_token=None):
        return self.request("POST", f"/api/data/{table}", record, device_token=device_token)

    def update(self, table, record_id, patch):
        return self.request("PATCH", f"/api/data/{table}/{record_id}", patch)

    def delete(self, table, record_id):
        return self.request("DELETE", f"/api/data/{table}/{record_id}")

    # ------------------------------------------------------------- storage
    def upload(self, bucket, filename, content, mime="application/octet-stream"):
        boundary = "----openbase" + hashlib.sha1(str(time.time()).encode()).hexdigest()[:8]
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: {mime}\r\n\r\n"
        ).encode() + content + f"\r\n--{boundary}--\r\n".encode()
        url = self.host + f"/api/storage/upload?bucket={urllib.parse.quote(bucket)}"
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Authorization": f"Bearer {self.access_token}",
        })
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read())

    def download(self, file_id, token=None):
        path = f"/api/storage/download/{file_id}" + (f"?token={token}" if token else "")
        return self.request("GET", path, raw=True)

    def sign_url(self, file_id, expires=3600):
        return self.request("GET", f"/api/storage/sign/{file_id}?expires={expires}")

    # ---------------------------------------------------------------- IoT
    def device_telemetry(self, device_token, metrics):
        return self.request("POST", "/api/iot/telemetry", metrics, device_token=device_token)

    def telemetry(self, device_id, from_iso=None, to_iso=None, limit=100):
        params = {"limit": str(limit)}
        if from_iso:
            params["from"] = from_iso
        if to_iso:
            params["to"] = to_iso
        return self.request("GET", f"/api/iot/telemetry/{device_id}?" + urllib.parse.urlencode(params))

    def send_command(self, device_id, command, payload=None, timeout_secs=60):
        body = {"device_id": device_id, "command": command, "timeout_secs": timeout_secs}
        if payload is not None:
            body["payload"] = payload
        return self.request("POST", "/api/iot/commands", body)

    def command(self, command_id):
        return self.request("GET", f"/api/iot/commands/{command_id}")


def demo(host):
    ob = OpenBase(host)

    print("=== OpenBase Python client demo ===\n")

    # 1. health
    status, health = ob.request("GET", "/health")
    print(f"health: {health['status']} (v{health['version']})\n")

    # 2. register + login as a user
    email = f"demo_{int(time.time())}@example.com"
    ob.register(email, "demopassword123")
    status, me = ob.login(email, "demopassword123")
    print(f"logged in as {me['user']['email']} (role: {me['user']['role']})\n")

    # 3. generated data API: create a row in a table that has a public read
    #    policy (create one in the dashboard: Tables → your table → Policies)
    status, rows = ob.select("sensors", select="name,temperature", limit=3, order="id.desc")
    print(f"sensors rows (status {status}): {rows}")

    # 4. insert + update + delete with our user token
    #    (needs a create policy for role 'authenticated' on the table)
    status, created = ob.insert("sensors", {"name": "py-client", "temperature": 23.5})
    print(f"insert: {status} {created}")
    if status == 201 and created.get("id"):
        status, updated = ob.update("sensors", created["id"], {"temperature": 24.0})
        print(f"update: {status} {updated}")
        status, _ = ob.delete("sensors", created["id"])
        print(f"delete: {status}")

    # 5. IoT: send telemetry with a device token and read it back
    #    (register a device in the dashboard and paste its obd_… token)
    device_token = os_env = None
    try:
        import os
        device_token = os.environ.get("OPENBASE_DEVICE_TOKEN")
    except Exception:
        pass
    if device_token:
        ob.device_telemetry(device_token, {"temperature": 21.7, "humidity": 55})
        status, recs = ob.telemetry(os.environ.get("OPENBASE_DEVICE_ID", "neoguard_001"), limit=5)
        print(f"\ntelemetry: {recs}")
    else:
        print("\n(set OPENBASE_DEVICE_TOKEN + OPENBASE_DEVICE_ID env vars to try IoT telemetry)")

    print("\nDone. See docs/API.md for the full surface.")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="http://localhost:8080")
    args = ap.parse_args()
    demo(args.host)
