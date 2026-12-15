// Bench test for the Cheap Yellow Display (ESP32-2432S028R): brings up each part
// watchgoose needs and reports over USB serial (115200). Not the honeypot.
//   screen   the watchgoose UI (boot screen, then the breakers with sample ports)
//   touch    XPT2046, raw and mapped coordinates on each tap
//   SD card  lists /config and /cves, reads /config/wifi.json
//   Wi-Fi    joins the network from wifi.json, shows the address
// USB commands: !shot (screenshot rows, as on the Wio), !reboot.
#include <ArduinoJson.h>
#include <SD.h>
#include <SPI.h>
#include <TFT_eSPI.h>
#include <WiFi.h>

#include "touch.h"
#include "ui.h"

// The board: ILI9341 on HSPI (TFT_eSPI, pins in boards/cyd/build.sh), XPT2046 touch
// on its own pins (bit-banged), microSD on VSPI, RGB LED active LOW.
static const int SD_SCK = 18, SD_MISO = 19, SD_MOSI = 23, SD_CS = 5;
static const int LED_R = 4, LED_G = 16, LED_B = 17;

TFT_eSPI tft;
static SPIClass sdSpi(VSPI);
static Touch touch;

static void backlight(bool on) { digitalWrite(TFT_BL, on ? HIGH : LOW); }

static void listDir(const char *path) {
  File dir = SD.open(path);
  if (!dir || !dir.isDirectory()) { Serial.printf("#SD %s: missing\n", path); return; }
  for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
    Serial.printf("#SD %s/%s %u\n", path, f.name(), (unsigned)f.size());
  }
}

static bool readWifi(char *ssid, size_t ssidSize, char *pass, size_t passSize) {
  File f = SD.open("/config/wifi.json");
  if (!f) return false;
  JsonDocument doc;
  bool ok = !deserializeJson(doc, f) && doc["ssid"].is<const char *>();
  f.close();
  if (!ok) return false;
  strlcpy(ssid, doc["ssid"], ssidSize);
  strlcpy(pass, doc["password"] | "", passSize);
  return ssid[0] != 0;
}

void setup() {
  Serial.begin(115200);
  for (int pin : {LED_R, LED_G, LED_B}) { pinMode(pin, OUTPUT); digitalWrite(pin, HIGH); }
  pinMode(TFT_BL, OUTPUT);
  tft.begin();
  tft.setRotation(1);   // landscape, USB port on the left... checked on the bench
  uiBegin(tft, backlight);
  uiSetKeyLabels("hold", "-", "tap");
  touch.begin();
  Serial.printf("#BENCH chip %s rev %d, %d MHz, heap %u, flash %u\n", ESP.getChipModel(),
                ESP.getChipRevision(), ESP.getCpuFreqMHz(), ESP.getFreeHeap(), ESP.getFlashChipSize());

  uiBootStep(BOOT_SD, STEP_BUSY);
  sdSpi.begin(SD_SCK, SD_MISO, SD_MOSI, SD_CS);
  bool sd = SD.begin(SD_CS, sdSpi, 4000000);
  uiBootStep(BOOT_SD, sd ? STEP_OK : STEP_FAIL, sd ? "" : "no card");
  Serial.printf("#BENCH sd %s, %llu MB\n", sd ? "ok" : "FAIL", sd ? SD.cardSize() >> 20 : 0ULL);
  char ssid[33] = "", pass[65] = "";
  if (sd) {
    listDir("/config");
    listDir("/cves");
    bool cfg = readWifi(ssid, sizeof(ssid), pass, sizeof(pass));
    uiBootStep(BOOT_CONFIG, cfg ? STEP_OK : STEP_FAIL, cfg ? "" : "no wifi.json");
    Serial.printf("#BENCH wifi.json %s\n", cfg ? "ok" : "missing");
  }
  uiBootStep(BOOT_TRAPS, STEP_SKIP, "bench");

  if (ssid[0]) {
    uiBootStep(BOOT_WIFI, STEP_BUSY, ssid);
    WiFi.mode(WIFI_STA);
    WiFi.begin(ssid, pass);
    unsigned long start = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - start < 20000) delay(200);
    bool joined = WiFi.status() == WL_CONNECTED;
    String ip = WiFi.localIP().toString();
    uiBootStep(BOOT_WIFI, joined ? STEP_OK : STEP_FAIL, joined ? ip.c_str() : "no network");
    uiSetNetwork(joined, ip.c_str());
    Serial.printf("#BENCH wifi %s %s rssi %d\n", joined ? "joined" : "FAIL", ip.c_str(), WiFi.RSSI());
  } else {
    uiBootStep(BOOT_WIFI, STEP_SKIP);
  }
  uiBootStep(BOOT_TIME, STEP_SKIP, "bench");
  static const uint16_t ports[] = {80, 23, 22, 8080};
  uiSetPorts(ports, 4, 3, 7547);
  uiSetRotation(600, 600, false);
  uiBootStep(BOOT_PORTS, STEP_OK, "80 23 22 8080");
  uiSetName("cyd-bench");
  delay(1500);
  uiBootDone();
}

static void usbCommand(const char *cmd) {
  if (!strcmp(cmd, "shot")) {
    static uint16_t px[320];
    Serial.println("#SHOT 320 240");
    for (int y = 0; y < 240; y++) {
      tft.readRect(0, y, 320, 1, px);
      Serial.printf("%03d", y);
      for (int x = 0; x < 320; x++) Serial.printf("%04X", px[x]);
      Serial.println();
    }
    Serial.println("#SHOT end");
  } else if (!strcmp(cmd, "reboot")) {
    ESP.restart();
  } else {
    Serial.println("#ERR unknown command");
  }
}

void loop() {
  static char line[64];
  static int len = 0;
  while (Serial.available()) {
    char c = Serial.read();
    if (c == '\n' || c == '\r') {
      line[len] = 0;
      if (len > 1 && line[0] == '!') usbCommand(line + 1);
      len = 0;
    } else if (len < (int)sizeof(line) - 1) {
      line[len++] = c;
    }
  }
  TouchPoint p;
  if (touch.tapped(p)) {
    Serial.printf("#TOUCH raw %d %d z %d -> %d %d\n", p.rawX, p.rawY, p.z, p.x, p.y);
    // Bench mapping: left third back, right third forward, middle opens.
    uiInput(p.x < 107 ? IN_LEFT : p.x > 213 ? IN_RIGHT : IN_PRESS);
  }
  uiLoop();
  delay(5);
}
