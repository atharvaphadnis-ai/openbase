#!/usr/bin/env python3
"""
OpenBase IoT device client (Python)
====================================

A complete device implementation for a Raspberry Pi, Linux board or any
Python-capable device. Features:

  * WebSocket connection for realtime command push + telemetry
  * Automatic reconnection and heartbeats
  * Command handling with acknowledgements
  * Telemetry batching fallback over HTTP

Usage:
    python3 openbase_device.py --host 192.168.1.50 --device my_rpi_001 --token obd_...

Register the device first in the dashboard (IoT → Devices) and copy the token.
Requires: pip install websocket-client (pure stdlib HTTP mode also shown below).
"""

import argparse
import json
import random
import signal
import socket
import sys
import threading
import time
import time as _time
from http.client import HTTPConnection
from urllib.parse import urlparse

try:
    import websocket  # pip install websocket-client
    HAS_WS = True
except ImportError:
    HAS_WS = False
    print("note: 'pip install websocket-client' enables realtime commands")


class OpenBaseDevice:
    def __init__(self, host, port, device_id, token, use_ws=True):
        self.host = host
        self.port = port
        self.device_id = device_id
        self.token = token
        self.ws = None
        self.use_ws = use_ws and HAS_WS
        self.running = True

    # ------------------------------------------------------------ WebSocket
    def connect_ws(self):
        url = f"ws://{self.host}:{self.port}/api/iot/ws?token={self.token}"
        self.ws = websocket.WebSocketApp(
            url,
            on_open=self._on_open,
            on_message=self._on_message,
            on_error=lambda ws, err: print(f"[ws] error: {err}"),
            on_close=lambda ws, code, msg: print("[ws] closed"),
        )
        # run forever in a daemon thread; reconnect handled by re-running
        def _run():
            while self.running:
                try:
                    self.ws.run_forever(ping_interval=25)
                except Exception as e:
                    print(f"[ws] reconnecting after error: {e}")
                if self.running:
                    time.sleep(3)
        threading.Thread(target=_run, daemon=True).start()

    def _on_open(self, ws):
        print(f"[ws] connected as {self.device_id}")
        ws.send(json.dumps({"type": "hello"}))

    def _on_message(self, ws, message):
        try:
            msg = json.loads(message)
        except json.JSONDecodeError:
            return
        mtype = msg.get("type")
        if mtype == "command":
            self.handle_command(msg)
        elif mtype == "welcome":
            print("[ws] welcome — pending commands are re-pushed automatically")

    def ws_send(self, obj):
        if self.ws:
            try:
                self.ws.send(json.dumps(obj))
            except Exception:
                pass

    # ------------------------------------------------------------ Commands
    def handle_command(self, msg):
        cmd, cid = msg.get("command"), msg.get("id")
        print(f"[command] {cmd} (payload: {msg.get('payload')})")
        status, response = "success", {"handled": True}
        # --- your hardware logic goes here ---
        if cmd == "reboot":
            response = {"rebooting": True}
            self.ws_send({"type": "ack", "command_id": cid, "status": status, "response": response})
            self.ack_http(cid, status, response)  # HTTP ack survives the reboot
            self.running = False
            return
        if cmd not in ("set_mode", "ping", "reset"):
            status, response = "failed", {"error": "unknown command"}
        # acknowledge over WebSocket (lowest latency)
        self.ws_send({"type": "ack", "command_id": cid, "status": status, "response": response})

    # ---------------------------------------------------------------- HTTP
    def _http(self, method, path, body=None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        }
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    def telemetry_http(self, data):
        """HTTP ingestion — works even without a WebSocket library."""
        data = dict(data)
        data.setdefault("device_id", self.device_id)
        status, body = self._http("POST", "/api/iot/telemetry", data)
        if status != 202:
            print(f"[telemetry] rejected: {status} {body.decode()}")
        return status == 202

    def telemetry_ws(self, data):
        self.ws_send({"type": "telemetry", "data": data})

    def heartbeat_http(self):
        status, _ = self._http("POST", "/api/iot/heartbeat")
        return status == 200

    def ack_http(self, command_id, status, response):
        self._http("POST", f"/api/iot/commands/{command_id}/ack",
                   {"status": status, "response": response})

    # ----------------------------------------------------------------- run
    def read_sensors(self):
        """Replace with real sensors (gpiozero, smbus, serial...)."""
        return {
            "temperature": round(20 + random.random() * 5, 2),
            "humidity": round(50 + random.random() * 10, 2),
            "cpu_temp": round(42 + random.random() * 8, 1),
        }

    def run(self, interval=10):
        if self.use_ws:
            print("connecting device WebSocket…")
            self.connect_ws()
        else:
            print("HTTP-only mode (telemetry + heartbeats, commands via ack API)")

        last_beat = 0.0
        while self.running:
            time.sleep(interval)
            if not self.running:
                break
            try:
                data = self.read_sensors()
                if self.use_ws and self.ws and self.ws.sock and self.ws.sock.connected:
                    self.telemetry_ws(data)
                else:
                    self.telemetry_http(data)
                print(f"[telemetry] {data}")
                if _time.time() - last_beat > 55:
                    last_beat = _time.time()
                    if not self.use_ws:
                        self.heartbeat_http()
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"[loop] {e} — retrying")


def main():
    ap = argparse.ArgumentParser(description="OpenBase IoT device client")
    ap.add_argument("--host", default="localhost", help="OpenBase host")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--device", required=True, help="device_id, e.g. my_rpi_001")
    ap.add_argument("--token", required=True, help="device token (obd_…)")
    ap.add_argument("--interval", type=float, default=10, help="seconds between readings")
    ap.add_argument("--no-ws", action="store_true", help="HTTP-only mode")
    args = ap.parse_args()

    dev = OpenBaseDevice(args.host, args.port, args.device, args.token, use_ws=not args.no_ws)

    def stop(*_):
        dev.running = False
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    dev.run(args.interval)


if __name__ == "__main__":
    main()
