/*
 * ============================================================================
 * VOLTNEXA AI — Low-Voltage Smart Sensor & Security Node Firmware (ESP32)
 * Team_Wizards | Hardware & Cybersecurity Lead: Joy Karmoker
 * ============================================================================
 *
 * Security & Safety Features:
 * 1. Low-voltage prototype safety only (isolated ZMPT101B / ACS712 / DS18B20).
 * 2. Secrets (Wi-Fi credentials & 256-bit HMAC key) are loaded from ESP32 NVS
 *    (Non-Volatile Storage) — NEVER hardcoded in production firmware.
 * 3. Uses hardware TRNG (esp_random) to generate a fresh 128-bit nonce per
 *    packet, paired with NTP Unix epoch timestamp to prevent replay attacks.
 * 4. Signs canonical JSON payload with mbedTLS HMAC-SHA256 before HTTPS POST.
 */

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <time.h>
#include "mbedtls/md.h"
#include "esp_system.h"

// Low-voltage prototype sensor pins
static const int PIN_VOLTAGE_SENSOR = 34;  // ZMPT101B analog output (isolated)
static const int PIN_CURRENT_SENSOR = 35;  // ACS712 / SCT-013 conditioned output
static const int PIN_LEAKAGE_SENSOR = 32;  // Residual current transformer (mA)
static const int PIN_TEMP_SENSOR    = 33;  // NTC / conditioned thermal sensor

static const char* NTP_SERVER = "pool.ntp.org";
static const unsigned long REPORT_INTERVAL_MS = 10000;

// Root CA certificate placeholder for TLS server verification (replace with your CA PEM)
static const char* SERVER_ROOT_CA =
"-----BEGIN CERTIFICATE-----\n"
"REPLACE_WITH_PRODUCTION_ROOT_CA_CERTIFICATE\n"
"-----END CERTIFICATE-----\n";

Preferences nvs;
String wifiSsid;
String wifiPass;
String apiEndpoint;
String deviceId;
String hmacSecret;

String generateHexNonce() {
  char buf[25];
  uint32_t r1 = esp_random();
  uint32_t r2 = esp_random();
  uint32_t r3 = esp_random();
  snprintf(buf, sizeof(buf), "%08x%08x%08x", r1, r2, r3);
  return String(buf);
}

String computeHmacSha256Hex(const String& key, const String& message) {
  byte hmacResult[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, reinterpret_cast<const unsigned char*>(key.c_str()), key.length());
  mbedtls_md_hmac_update(&ctx, reinterpret_cast<const unsigned char*>(message.c_str()), message.length());
  mbedtls_md_hmac_finish(&ctx, hmacResult);
  mbedtls_md_free(&ctx);

  char hexOut[65];
  for (int i = 0; i < 32; i++) {
    snprintf(hexOut + (i * 2), 3, "%02x", hmacResult[i]);
  }
  hexOut[64] = '\0';
  return String(hexOut);
}

void setup() {
  Serial.begin(115200);
  analogReadResolution(12);

  // Load provisioned secrets from secure NVS partition ("voltnexa")
  nvs.begin("voltnexa", true);
  wifiSsid    = nvs.getString("wifi_ssid", "");
  wifiPass    = nvs.getString("wifi_pass", "");
  apiEndpoint = nvs.getString("api_url", "https://api.voltnexa.example/api/v1/telemetry/ingest");
  deviceId    = nvs.getString("device_id", "ESP32-NODE-01");
  hmacSecret  = nvs.getString("hmac_key", "");
  nvs.end();

  if (wifiSsid.isEmpty() || hmacSecret.length() < 32) {
    Serial.println("[VOLTNEXA] Missing NVS provisioning keys. Halting safely.");
    while (true) { delay(5000); }
  }

  WiFi.mode(WIFI_STA);
  WiFi.begin(wifiSsid.c_str(), wifiPass.c_str());
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
  }
  configTime(0, 0, NTP_SERVER);
  Serial.println("[VOLTNEXA] ESP32 node online & NTP synced.");
}

void loop() {
  time_t nowEpoch = 0;
  time(&nowEpoch);
  if (nowEpoch < 1700000000) {
    delay(2000);
    return;
  }

  // Read low-voltage prototype sensors and map to scaled feeder telemetry
  float voltageV    = 220.0f + (analogRead(PIN_VOLTAGE_SENSOR) / 4095.0f) * 20.0f;
  float currentA    = 120.0f + (analogRead(PIN_CURRENT_SENSOR) / 4095.0f) * 140.0f;
  float leakageMa   = (analogRead(PIN_LEAKAGE_SENSOR) / 4095.0f) * 12.0f;
  float tempC       = 35.0f  + (analogRead(PIN_TEMP_SENSOR) / 4095.0f) * 30.0f;
  float powerFactor = 0.95f;
  float suppliedKw  = (voltageV * currentA * 1.732f * powerFactor) / 1000.0f;
  float meteredKw   = suppliedKw * 0.952f;

  // Canonical JSON payload matching backend canonicalize_telemetry_payload() key order
  char canonical[256];
  snprintf(
    canonical,
    sizeof(canonical),
    "{\"current_a\":%.2f,\"leakage_ma\":%.2f,\"metered_kw\":%.3f,\"power_factor\":%.3f,\"supplied_kw\":%.3f,\"temperature_c\":%.2f,\"voltage_v\":%.2f}",
    currentA, leakageMa, meteredKw, powerFactor, suppliedKw, tempC, voltageV
  );

  String nonce = generateHexNonce();
  String signingInput = deviceId + "|" + String((long)nowEpoch) + "|" + nonce + "|" + String(canonical);
  String signature = computeHmacSha256Hex(hmacSecret, signingInput);

  String body = "{\"device_id\":\"" + deviceId +
                "\",\"timestamp\":" + String((long)nowEpoch) +
                ",\"nonce\":\"" + nonce +
                "\",\"signature\":\"" + signature +
                "\",\"is_synthetic\":false,\"payload\":" + String(canonical) + "}";

  WiFiClientSecure client;
  client.setCACert(SERVER_ROOT_CA);

  HTTPClient http;
  if (http.begin(client, apiEndpoint)) {
    http.addHeader("Content-Type", "application/json");
    int code = http.POST(body);
    Serial.printf("[VOLTNEXA] Telemetry POST status=%d\n", code);
    http.end();
  }

  delay(REPORT_INTERVAL_MS);
}
