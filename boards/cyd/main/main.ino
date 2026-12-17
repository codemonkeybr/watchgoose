// watchgoose on the Cheap Yellow Display (ESP32-2432S028R): one ESP32 runs both the
// decoys (decoys/) and the app (app/), with the rows between them in memory (link.h).
// This file supplies the board: Wi-Fi and TLS, touch, speaker, RGB LED, SD card.
//
// Touch (landscape, USB port on the left):
//   left / right edge     previous / next screen (not on the event list)
//   swipe left / right    next / previous screen
//   event list            tap a row: open it; the arrow buttons or a swipe up/down
//                         scroll a page; on an open event a tap goes back
//   top bar               mute / unmute
//   hold 1 s              acknowledge the alarm, reset tripped breakers
//   hold 3 s              screen off (a touch or an alarm wakes it)
//   any tap on the alarm  acknowledge
// USB (115200): the same "!" commands as the Wio; the event feed and the relayed rows
// start once something is typed (the CH340 does not say when a terminal opens).
#include <ArduinoJson.h>
#include <FS.h>
#include <SD.h>
#include <SPI.h>
#include <TFT_eSPI.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <esp_partition.h>

#include "app.h"
#include "decoys.h"
#include "link.h"
#include "touch.h"
#include "traps.h"
#include "ui.h"

static const int SD_SCK = 18, SD_MISO = 19, SD_MOSI = 23, SD_CS = 5;
static const int LED_R = 4, LED_G = 16, LED_B = 17;  // active LOW
static const int SPEAKER = 26;                       // through the on-board amplifier

static TFT_eSPI tft;
static SPIClass sdSpi(VSPI);
static Touch touch;
static LinkEnd appEnd, decoyEnd;

// The USB serial port, noting when the PC first sends something: the CH340 does not
// tell when a terminal opens, so the event feed and the relayed rows start then.
class UsbPort : public Stream {
 public:
  bool heard = false;
  int available() override { return Serial.available(); }
  int peek() override { return Serial.peek(); }
  int read() override {
    const int c = Serial.read();
    if (c >= 0) heard = true;
    return c;
  }
  size_t write(uint8_t c) override { return Serial.write(c); }
  size_t write(const uint8_t *buf, size_t len) override { return Serial.write(buf, len); }
  void flush() override { Serial.flush(); }
};
static UsbPort usb;

// ---- the decoys' side: Wi-Fi and TLS -------------------------------------------

static bool wifiJoin(const char *ssid, const char *password) {
  WiFi.disconnect();
  WiFi.begin(ssid, password);
  const unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - start < 8000) delay(100);
  return WiFi.status() == WL_CONNECTED;
}

static bool wifiUp() { return WiFi.status() == WL_CONNECTED; }

static void localIp(uint8_t a[4]) {
  const IPAddress ip = WiFi.localIP();
  for (int i = 0; i < 4; i++) a[i] = ip[i];
}

static int rssi() { return WiFi.RSSI(); }

static long freeHeap() { return (long)ESP.getFreeHeap(); }

static bool resolve(const char *host, uint8_t a[4]) {
  IPAddress ip;
  if (WiFi.hostByName(host, ip) != 1) return false;
  for (int i = 0; i < 4; i++) a[i] = ip[i];
  return true;
}

// A TLS connection takes ~45 KB of heap with two 16 KB record buffers: the reason the
// app keeps its tables small on this board. Servers are verified against the CA
// bundle built into the ESP32 core (in flash), which costs no RAM until it is used,
// unlike decoys/src/ca_roots.h.
static void *tlsOpen(const char *host, int port, bool verify) {
  log_i("tls %s: heap %u, largest block %u", host, ESP.getFreeHeap(), ESP.getMaxAllocHeap());
  WiFiClientSecure *c = new WiFiClientSecure();
  if (!c) return nullptr;
  if (verify) c->useBuiltinCACertBundle();
  else c->setInsecure();  // downloads are checked by their signature
  c->setHandshakeTimeout(15);
  if (!c->connect(host, port)) {
    delete c;
    return nullptr;
  }
  return c;
}

static int tlsWrite(void *conn, const uint8_t *buf, int len) {
  return ((WiFiClientSecure *)conn)->write(buf, len);
}

static int tlsRead(void *conn, uint8_t *buf, int size) {
  WiFiClientSecure *c = (WiFiClientSecure *)conn;
  if (c->available()) {
    const int n = c->read(buf, size);
    if (n > 0) return n;
  }
  return c->connected() ? -1 : 0;
}

static void tlsClose(void *conn) {
  WiFiClientSecure *c = (WiFiClientSecure *)conn;
  c->stop();
  delete c;
}

static void startDecoys() {
  DecoyBoard board = {&decoyEnd, wifiJoin, wifiUp, localIp, rssi, freeHeap, resolve,
                      tlsOpen, tlsWrite, tlsRead, tlsClose};
  board.clients = 6;  // the ESP32 has 16 sockets to the Wio's 8
  decoysBegin(board);
}

// ---- the app's side ---------------------------------------------------------------

static void backlight(bool on) { digitalWrite(TFT_BL, on ? HIGH : LOW); }

static bool sdBegin() {
  sdSpi.begin(SD_SCK, SD_MISO, SD_MOSI, SD_CS);
  return SD.begin(SD_CS, sdSpi, 4000000);
}

// The CYD's own keys in /config/honeypot.json, read before the screen starts:
//   "rotate_180": true                 the screen (and touch) upside down
//   "touch": {"swap_xy": true, "flip_x": true, "flip_y": true}
//                                      for a panel whose touch film is mounted another
//                                      way (the defaults fit the ESP32-2432S028R)
static bool rotate180 = false;

static void readBoardConfig() {
  if (!sdBegin()) return;  // the app mounts the card again and reports the error
  File f = SD.open("/config/honeypot.json", FILE_READ);
  if (!f) return;
  JsonDocument doc;
  if (!deserializeJson(doc, f)) {
    rotate180 = doc["rotate_180"] | false;
    JsonObjectConst t = doc["touch"];
    touch.swapXY = t["swap_xy"] | touch.swapXY;
    touch.flipX = t["flip_x"] | touch.flipX;
    touch.flipY = t["flip_y"] | touch.flipY;
  }
  f.close();
  if (rotate180) {  // the touch turns with the screen
    touch.flipX = !touch.flipX;
    touch.flipY = !touch.flipY;
  }
}

static void beep(int ms) { tone(SPEAKER, 3000, ms); }

static void reboot() {
  Serial.flush();
  delay(100);
  ESP.restart();
}

static bool usbOpen() { return usb.heard; }

// The traps' match text (~25 KB) lives in the data partition of the flash, mapped
// into memory, instead of the heap: TLS needs that heap (see tlsOpen). It is written
// only when it changed, so the flash is not worn by every boot.
static const char *keepInFlash(const char *text, size_t len) {
  static const esp_partition_t *part =
      esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_SPIFFS, nullptr);
  static esp_partition_mmap_handle_t handle;
  static const void *mapped = nullptr;
  if (!part || len > part->size) return nullptr;
  if (mapped) {  // the previous copy: nobody reads it while traps reload
    esp_partition_munmap(handle);
    mapped = nullptr;
  }
  bool same = true;
  char chunk[256];
  for (size_t at = 0; at < len && same; at += sizeof(chunk)) {
    const size_t n = len - at < sizeof(chunk) ? len - at : sizeof(chunk);
    same = esp_partition_read(part, at, chunk, n) == ESP_OK && !memcmp(chunk, text + at, n);
  }
  if (!same) {
    const size_t span = (len + 4095) & ~(size_t)4095;  // erase works in 4 KB sectors
    if (esp_partition_erase_range(part, 0, span) != ESP_OK || esp_partition_write(part, 0, text, len) != ESP_OK)
      return nullptr;
  }
  if (esp_partition_mmap(part, 0, len, ESP_PARTITION_MMAP_DATA, &mapped, &handle) != ESP_OK) {
    mapped = nullptr;
    return nullptr;
  }
  log_i("trap text in flash (%u bytes, %s)", (unsigned)len, same ? "unchanged" : "rewritten");
  return (const char *)mapped;
}

// ---- touch ------------------------------------------------------------------------

static void readTouch() {
  static bool down = false, moved = false, longDone = false, veryLongDone = false;
  static unsigned long since = 0;
  static TouchPoint first, last;
  TouchPoint p;
  const bool now = touch.read(p);
  if (now && !down) {  // finger down
    down = true;
    moved = longDone = veryLongDone = false;
    since = millis();
    first = last = p;
    return;
  }
  if (now && down) {
    last = p;
    if (abs(p.x - first.x) > 25 || abs(p.y - first.y) > 25) moved = true;  // a swipe, not a hold
    const unsigned long held = millis() - since;
    if (moved) return;
    if (!longDone && held >= 1000) {
      longDone = true;
      appInput(IN_ACK);
    } else if (longDone && !veryLongDone && held >= 3000) {
      veryLongDone = true;
      appInput(IN_DISPLAY);
    }
    return;
  }
  if (!now && down) {  // finger up: a tap or a swipe, unless it was held
    down = false;
    if (longDone || millis() - since < 30) return;
    const int dx = last.x - first.x, dy = last.y - first.y;
    if (abs(dx) > 50 && abs(dx) > 2 * abs(dy)) return appInput(uiAlarmActive() ? IN_ACK : dx < 0 ? IN_RIGHT : IN_LEFT);
    if (abs(dy) > 50 && abs(dy) > 2 * abs(dx)) return appInput(uiAlarmActive() ? IN_ACK : dy < 0 ? IN_PAGE_DOWN : IN_PAGE_UP);
    const UiInput in = uiTouchAt(first.x, first.y);
    if (in != IN_NONE) appInput(in);
  }
}

void setup() {
  Serial.setTxBufferSize(1024);  // small: TLS needs the heap more than the feed does
  Serial.setRxBufferSize(1280);  // a !data row from tools/sdpush.py is ~1.1 KB
  Serial.begin(115200);
  for (int pin : {LED_R, LED_G, LED_B}) {
    pinMode(pin, OUTPUT);
    digitalWrite(pin, HIGH);
  }
  pinMode(TFT_BL, OUTPUT);
  backlight(true);
  readBoardConfig();
  tft.begin();
  tft.setRotation(rotate180 ? 3 : 1);  // landscape, USB port on the left (right if turned)
  touch.begin();
  uiSetHints({"hold 1s: reset  3s: screen off  top: mute", "tap: open  arrows: scroll  swipe: screens",
              "tap: back", "top bar: mute  hold 3s: screen off", "tap anywhere: acknowledge"});
  uiSetTouch(true);
  uiBegin(tft, backlight);

  // Start the Wi-Fi driver before the traps take ~100 KB of heap: its receive
  // buffers need internal RAM, and later there is not enough left in one piece.
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);          // a dozing radio misses beacons: the router drops it
  WiFi.setAutoReconnect(false);  // the decoys rejoin themselves

  trapsSetTextStore(keepInFlash);
  appEnd.connect(&decoyEnd);
  decoyEnd.connect(&appEnd);
  AppBoard board = {&appEnd, &usb, usbOpen, &tft, sdBegin, beep, reboot, startDecoys};
  board.rotating = 2;
  appBegin(board);
}

void loop() {
  readTouch();
  decoysLoop();
  appLoop();
  digitalWrite(LED_R, uiAlarmActive() ? LOW : HIGH);
}
