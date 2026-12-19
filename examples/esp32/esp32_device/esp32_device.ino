/*
 * OpenBase IoT example — ESP32 / ESP8266 (Arduino)
 * =================================================
 * A complete device client that:
 *   1. Registers the device with OpenBase (run once, or register in the dashboard)
 *   2. Connects over WebSocket for realtime commands + telemetry
 *   3. Sends telemetry every 10 seconds and answers remote commands
 *
 * Works on ESP32 (recommended) and ESP8266 with minor changes.
 *
 * Libraries (Arduino Library Manager):
 *   - ArduinoJson            by Benoit Blanchon
 *   - WebSockets             by Markus Sattler (Links2004)
 *   - DHT sensor library     by Adafruit (optional, for the demo sensor)
 *
 * Setup:
 *   1. Start OpenBase and open the dashboard → IoT → Devices
 *   2. Register a device with id "esp32_demo_001" and copy the obd_… token
 *   3. Paste your WiFi credentials and the token below, then flash.
 */

#include <Arduino.h>
#include <WiFi.h>                 // ESP8266: <ESP8266WiFi.h>
#include <WebSocketsClient.h>
#include <ArduinoJson.h>

// ---------------- configuration ----------------
const char* WIFI_SSID     = "YourWifiName";
const char* WIFI_PASSWORD = "YourWifiPassword";

const char* OPENBASE_HOST = "192.168.1.50";  // machine running OpenBase
const int   OPENBASE_PORT = 8080;

const char* DEVICE_ID     = "esp32_demo_001";
const char* DEVICE_TOKEN   = "obd_PASTE_YOUR_DEVICE_TOKEN";

const unsigned long TELEMETRY_INTERVAL_MS = 10000;  // 10 seconds
const unsigned long HEARTBEAT_INTERVAL_MS = 30000;  // 30 seconds
// -------------------------------------------------

WebSocketsClient webSocket;
unsigned long lastTelemetry = 0;
unsigned long lastHeartbeat = 0;
bool connected = false;

/* Send a reading to OpenBase over the device WebSocket.
   The payload is arbitrary JSON — use whatever metrics your hardware has. */
void sendTelemetry(float temperature, float humidity, int lux) {
  StaticJsonDocument<256> doc;
  doc["type"] = "telemetry";
  JsonObject data = doc.createNestedObject("data");
  data["temperature"] = temperature;
  data["humidity"]   = humidity;
  data["lux"]         = lux;
  data["heap_kb"]     = ESP.getFreeHeap() / 1024;   // ESP8266: ESP.getFreeHeap()
  String out;
  serializeJson(doc, out);
  webSocket.sendTXT(out);
  Serial.println("[telemetry] " + out);
}

/* Acknowledge a remote command so the dashboard shows success. */
void ackCommand(const char* commandId, const char* status) {
  StaticJsonDocument<192> doc;
  doc["type"]       = "ack";
  doc["command_id"] = commandId;
  doc["status"]     = status;
  doc["response"]   = "handled on device";
  String out;
  serializeJson(doc, out);
  webSocket.sendTXT(out);
}

void handleCommand(JsonVariant command) {
  const char* cmd = command["command"] | "";
  const char* id  = command["id"] | "";
  Serial.printf("[command] %s\n", cmd);

  if (strcmp(cmd, "reboot") == 0) {
    ackCommand(id, "success");
    delay(500);
    ESP.restart();
  } else if (strcmp(cmd, "set_led") == 0) {
    // demo: payload { "on": true }
    bool on = command["payload"]["on"] | false;
    digitalWrite(2, on ? HIGH : LOW);   // built-in LED
    ackCommand(id, "success");
  } else {
    ackCommand(id, "failed");            // unknown command
  }
}

void webSocketEvent(WStype_t type, uint8_t* payload, size_t length) {
  switch (type) {
    case WStype_CONNECTED:
      connected = true;
      Serial.println("[ws] connected to OpenBase");
      break;
    case WStype_DISCONNECTED:
      connected = false;
      Serial.println("[ws] disconnected (auto-reconnect is handled by the library)");
      break;
    case WStype_TEXT: {
      StaticJsonDocument<512> doc;
      if (deserializeJson(doc, payload, length)) return;
      const char* t = doc["type"] | "";
      if (strcmp(t, "command") == 0)   handleCommand(doc);
      if (strcmp(t, "welcome") == 0)   Serial.println("[ws] welcomed by server");
      if (strcmp(t, "heartbeat_ack") == 0) {} // keepalive ok
      break;
    }
    default: break;
  }
}

void setup() {
  Serial.begin(115200);
  pinMode(2, OUTPUT);

  Serial.printf("\nOpenBase ESP32 example — device %s\n", DEVICE_ID);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED) { delay(400); Serial.print("."); }
  Serial.printf("\nWiFi ok, IP: %s\n", WiFi.localIP().toString().c_str());

  /* The device WebSocket authenticates with the device token.
     Pending commands are re-pushed automatically after reconnect. */
  String path = String("/api/iot/ws?token=") + DEVICE_TOKEN;
  webSocket.begin(OPENBASE_HOST, OPENBASE_PORT, path);
  webSocket.onEvent(webSocketEvent);
  webSocket.setReconnectInterval(3000);
}

void loop() {
  webSocket.loop();

  unsigned long now = millis();

  if (now - lastHeartbeat >= HEARTBEAT_INTERVAL_MS) {
    lastHeartbeat = now;
    if (connected) {
      webSocket.sendTXT("{\"type\":\"heartbeat\"}");
    }
  }

  if (now - lastTelemetry >= TELEMETRY_INTERVAL_MS) {
    lastTelemetry = now;
    if (connected) {
      /* Replace these with your real sensors (DHT22, BH1750, ...) */
      float temperature = 20.0 + (random(0, 100) / 10.0);
      float humidity    = 45.0 + (random(0, 200) / 10.0);
      int   lux         = random(300, 2400);
      sendTelemetry(temperature, humidity, lux);
    }
  }
}

/* ------------------------------------------------------------------------
 * HTTP alternative (works on any Arduino-compatible board with networking):
 *
 *   POST /api/iot/telemetry
 *   Authorization: Bearer <DEVICE_TOKEN>
 *   Content-Type: application/json
 *   { "temperature": 22.5, "humidity": 61 }
 *
 *   POST /api/iot/heartbeat
 *   Authorization: Bearer <DEVICE_TOKEN>
 *
 * Poll for commands (if you cannot hold a WebSocket):
 *   GET  /api/iot/commands?status=pending     (dashboard token)  — or use
 *   the WebSocket/MQTT command delivery instead.
 * ------------------------------------------------------------------------ */
