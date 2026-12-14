// SAMD51 side of the honeypot: SD card, traps, screen, buzzer, and the link to the
// RTL8720 (radio/). The radio accepts connections; this side decides what they are,
// answers HTTP, and records every event in /logs/YYYY-MM-DD.jsonl.
//
//   top-left button (C)   mute / unmute the buzzer
//
// Rows from the radio are relayed to USB; lines typed on USB go to the radio.
// SD card files: docs/DESIGN.md. Protocol: the comment at the top of radio.ino.
#include <ArduinoJson.h>
#include <Seeed_Arduino_FS.h>
#include <TFT_eSPI.h>
#include <time.h>

#include "traps.h"

static_assert(SERIAL_BUFFER_SIZE >= 2048, "build with boards/wio/flash.sh (bigger serial buffer)");

static const int CAPTURE = 768;    // the radio never sends more per request
static const int CHUNK = 300;      // reply bytes per $SEND row
static const int RECENT = 7;
static const int MAX_HITS = 4;
// Persona per port: what the Server header claims to be.
static const char *serverFor(int port) {
  switch (port) {
    case 7547: return "RomPager/4.07 UPnP/1.0";  // TR-069 stack of many ISP routers
    case 37215:
    case 52869: return "Linux, UPnP/1.0, Portable SDK for UPnP devices/1.6.6";
    default: return "Apache/2.4.49 (Unix)";  // a famously vulnerable Apache
  }
}

static TFT_eSPI tft;

// ---- configuration (SD card) ----------------------------------------------

static bool sdOk = false;
static char ssid[33], password[65];
static bool haveCredentials = false;
static int fixedPorts[3] = {80, 23, 22};
static int nFixed = 3;
// IoT ports (7547, 37215, 52869) alternate with the classic services.
static int rotatePorts[12] = {8080, 7547, 21, 37215, 25, 52869, 3306, 445, 3389, 5900, 443};
static int nRotate = 11;
static unsigned long rotateMs = 10UL * 60 * 1000;
// A rotating port that is being attacked stays open until it has been quiet this
// long, so an attacker who found it can come back with the exploit.
static unsigned long holdMs = 10UL * 60 * 1000;
// Screen clock only; logs are always UTC. "timezone" (POSIX TZ, with summer-time
// rules) wins over a fixed "utc_offset_minutes".
static long utcOffset = 0;  // seconds
static bool localZone = false;

static void readPorts(JsonArray list, int *out, int &n, int max) {
  if (list.isNull()) return;
  n = 0;
  for (int p : list)
    if (n < max && p > 0) out[n++] = p;
}

static void loadConfig() {
  sdOk = SD.begin(SDCARD_SS_PIN, SDCARD_SPI, 4000000UL);
  if (!sdOk) return;
  JsonDocument doc;
  File f = SD.open("/config/wifi.json", FILE_READ);
  if (f && !deserializeJson(doc, f) && doc["ssid"].is<const char *>()) {
    strlcpy(ssid, doc["ssid"], sizeof(ssid));
    strlcpy(password, doc["password"] | "", sizeof(password));
    haveCredentials = ssid[0] != 0;
  }
  if (f) f.close();
  // Optional: {"fixed":[80,23,22],"rotate":[...],"rotate_minutes":30,
  //            "timezone":"CST6"}
  f = SD.open("/config/honeypot.json", FILE_READ);
  if (f && !deserializeJson(doc, f)) {
    readPorts(doc["fixed"], fixedPorts, nFixed, 3);
    readPorts(doc["rotate"], rotatePorts, nRotate, 12);
    rotateMs = (doc["rotate_minutes"] | 10) * 60000UL;
    holdMs = (doc["hold_minutes"] | 10) * 60000UL;
    utcOffset = (doc["utc_offset_minutes"] | 0) * 60L;
    const char *zone = doc["timezone"];  // e.g. "CST6": UTC-6 all year
    if (zone && *zone) {
      setenv("TZ", zone, 1);
      tzset();
      localZone = true;
    }
  }
  if (f) f.close();
}

// ---- time --------------------------------------------------------------------

static long epochAtBoot = 0;  // 0 until NTP answers

static long now() { return epochAtBoot ? epochAtBoot + millis() / 1000 : 0; }

static void formatTime(char *out, size_t size, const char *format, bool local) {
  const time_t t = now();
  struct tm tm;
  if (local && localZone) {
    localtime_r(&t, &tm);
  } else {
    const time_t shifted = t + (local ? utcOffset : 0);
    gmtime_r(&shifted, &tm);
  }
  strftime(out, size, format, &tm);
}

// ---- screen --------------------------------------------------------------------

static bool joined = false, muted = false;
static char ip[16] = "";
static char portText[48] = "";
static int events = 0, hitsTotal = 0, dropped = 0;
static int rotateIndex = 0;
static unsigned long lastRotate = 0;
static unsigned long lastRotatingHit = 0;  // 0: no traffic since it opened

static bool held() { return lastRotatingHit && millis() - lastRotatingHit < holdMs; }

struct Line {
  char text[54];
  uint16_t color;
};
static Line recent[RECENT];

static void text(int x, int y, const char *s, uint16_t fg, uint16_t bg = TFT_BLACK, int font = 2,
                 int pad = 320) {
  tft.setTextColor(fg, bg);
  tft.setTextPadding(pad);
  tft.drawString(s, x, y, font);
}

static uint16_t severityColor(Severity s) {
  switch (s) {
    case SEV_CRITICAL: return TFT_RED;
    case SEV_HIGH: return TFT_ORANGE;
    case SEV_MEDIUM: return TFT_YELLOW;
    default: return TFT_CYAN;
  }
}

static void drawHeader() {
  char clock[24] = "--:--";  // until NTP answers
  if (now()) formatTime(clock, sizeof(clock), "%H:%M", true);
  char s[64];
  snprintf(s, sizeof(s), "WATCHGOOSE  %d traps%s", trapsCount(), muted ? "  (muted)" : "");
  text(4, 4, s, TFT_CYAN, TFT_BLACK, 2, 270);
  tft.setTextDatum(TR_DATUM);
  text(316, 4, clock, TFT_WHITE, TFT_BLACK, 2, 50);
  tft.setTextDatum(TL_DATUM);
}

static void drawStatus() {
  char s[64];
  if (!sdOk)
    text(4, 24, "SD card not found", TFT_RED, TFT_BLACK, 4);
  else if (!haveCredentials)
    text(4, 24, "no /config/wifi.json", TFT_RED, TFT_BLACK, 4);
  else if (!joined) {
    snprintf(s, sizeof(s), "joining %s...", ssid);
    text(4, 24, s, TFT_YELLOW, TFT_BLACK, 4);
  } else
    text(4, 24, ip, TFT_WHITE, TFT_BLACK, 4);

  if (joined && rotateMs && nRotate && held()) {
    snprintf(s, sizeof(s), "ports %s   held: under attack", portText);
  } else if (joined && rotateMs && nRotate) {
    const unsigned long left = (rotateMs - (millis() - lastRotate)) / 60000 + 1;
    snprintf(s, sizeof(s), "ports %s   next in %lu min", portText, left);
  } else {
    snprintf(s, sizeof(s), "ports %s", portText);
  }
  text(4, 54, s, TFT_LIGHTGREY);
  snprintf(s, sizeof(s), "events %d   trap hits %d   dropped %d", events, hitsTotal, dropped);
  text(4, 72, s, TFT_LIGHTGREY);
}

static void drawAlert(const char *s, uint16_t bg) {
  text(0, 92, s, TFT_WHITE, bg, 2);
}

static void drawRecent() {
  for (int i = 0; i < RECENT; i++) text(4, 114 + i * 18, recent[i].text, recent[i].color);
}

static void pushRecent(const char *s, uint16_t color) {
  for (int i = RECENT - 1; i > 0; i--) recent[i] = recent[i - 1];
  strlcpy(recent[0].text, s, sizeof(recent[0].text));
  recent[0].color = color;
  drawRecent();
}

// ---- buzzer --------------------------------------------------------------------

static unsigned long secondBeepAt = 0;

static void beep(Severity s) {
  if (muted) return;
  // 4 kHz is the buzzer's resonance (Seeed: 78 dB at 10 cm), its loudest pitch.
  tone(WIO_BUZZER, 4000, s >= SEV_HIGH ? 220 : 140);
  if (s >= SEV_HIGH) secondBeepAt = millis() + 320;
}

// ---- radio link ------------------------------------------------------------------

static void sendRow(const char *body) {
  uint8_t sum = 0;
  for (const char *p = body; *p; p++) sum ^= *p;
  char tail[6];
  snprintf(tail, sizeof(tail), "*%02X\n", sum);
  RTL8720D.print('$');
  RTL8720D.print(body);
  RTL8720D.print(tail);
}

static void appendHex(char *out, size_t size, const uint8_t *buf, int len) {
  size_t n = strlen(out);
  for (int i = 0; i < len && n + 3 < size; i++, n += 2) snprintf(out + n, 3, "%02X", buf[i]);
}

static void sendCredentials() {
  // Hex, so no character of the SSID or password can break the row.
  char body[8 + 2 * (sizeof(ssid) + sizeof(password))] = "W,";
  appendHex(body, sizeof(body), (const uint8_t *)ssid, strlen(ssid));
  strlcat(body, ",", sizeof(body));
  appendHex(body, sizeof(body), (const uint8_t *)password, strlen(password));
  sendRow(body);
}

static int rotatingPort() { return nRotate ? rotatePorts[rotateIndex % nRotate] : 0; }

static void sendPorts() {
  lastRotatingHit = 0;  // a new port starts unheld
  char body[64] = "PORTS";
  portText[0] = 0;
  char p[8];
  for (int i = 0; i < nFixed; i++) {
    snprintf(p, sizeof(p), ",%d", fixedPorts[i]);
    strlcat(body, p, sizeof(body));
    strlcat(portText, p + 1, sizeof(portText));
    strlcat(portText, " ", sizeof(portText));
  }
  if (nRotate) {
    snprintf(p, sizeof(p), ",%d", rotatePorts[rotateIndex % nRotate]);
    strlcat(body, p, sizeof(body));
    snprintf(p, sizeof(p), "[%d]", rotatePorts[rotateIndex % nRotate]);
    strlcat(portText, p, sizeof(portText));
  }
  sendRow(body);
}

static void sendReply(int id, const char *reply, int len) {
  char body[16 + 2 * CHUNK];
  for (int at = 0; at < len; at += CHUNK) {
    snprintf(body, sizeof(body), "SEND,%d,", id);
    appendHex(body, sizeof(body), (const uint8_t *)reply + at, min(CHUNK, len - at));
    sendRow(body);
  }
  snprintf(body, sizeof(body), "CLOSE,%d", id);
  sendRow(body);
}

// ---- events ------------------------------------------------------------------------

static const char *serviceName(int port) {
  switch (port) {
    case 80: case 8080: return "http";
    case 23: return "telnet";
    case 22: return "ssh";
    case 21: return "ftp";
    case 25: return "smtp";
    case 443: return "https";
    case 445: return "smb";
    case 3306: return "mysql";
    case 3389: return "rdp";
    case 5900: return "vnc";
    case 7547: return "tr069";
    case 37215: return "upnp-huawei";
    case 52869: return "upnp";
    default: return "tcp";
  }
}

// Printable ASCII kept, everything else as \xNN, so the log stays valid UTF-8.
static void printable(char *out, size_t size, const char *in, int len) {
  size_t n = 0;
  for (int i = 0; i < len && n + 5 < size; i++) {
    const uint8_t c = in[i];
    if (c >= 32 && c < 127) out[n++] = c;
    else if (c == '\r') { out[n++] = '\\'; out[n++] = 'r'; }
    else if (c == '\n') { out[n++] = '\\'; out[n++] = 'n'; }
    else n += snprintf(out + n, size - n, "\\x%02X", c);
  }
  out[n] = 0;
}

static void header(const Request &r, const char *name, char *out, size_t size) {
  out[0] = 0;
  const int n = strlen(name);
  for (int i = 0; i + n < r.headersLen; i++) {
    if ((i == 0 || r.headers[i - 1] == '\n') && !strncasecmp(r.headers + i, name, n) &&
        r.headers[i + n] == ':') {
      int start = i + n + 1;
      while (start < r.headersLen && r.headers[start] == ' ') start++;
      int end = start;
      while (end < r.headersLen && r.headers[end] != '\r' && r.headers[end] != '\n') end++;
      printable(out, size, r.headers + start, end - start);
      return;
    }
  }
}

static void logEvent(JsonDocument &ev) {
  if (Serial.dtr()) {  // live feed on USB: "#EV {...}"
    Serial.print("\r\n#EV ");
    serializeJson(ev, Serial);
    Serial.print("\r\n");
  }
  if (!sdOk) return;
  char path[32] = "/logs/undated.jsonl";
  if (now()) formatTime(path, sizeof(path), "/logs/%Y-%m-%d.jsonl", false);
  SD.mkdir("/logs");
  File f = SD.open(path, FILE_APPEND);
  if (!f) return;
  serializeJson(ev, f);
  f.print('\n');
  f.close();
}

static void stamp(JsonDocument &ev) {
  char t[24];
  if (now()) {
    formatTime(t, sizeof(t), "%Y-%m-%dT%H:%M:%SZ", false);
    ev["t"] = t;
  } else {
    ev["uptime"] = millis() / 1000;
  }
}

static int httpReply(char *out, size_t size, int port, int status, const char *body) {
  const char *reason = status == 200 ? "OK" : status == 201 ? "Created" : status == 302 ? "Found"
                     : status == 400 ? "Bad Request" : status == 401 ? "Unauthorized"
                     : status == 403 ? "Forbidden" : status == 404 ? "Not Found"
                     : status == 500 ? "Internal Server Error" : "Service Unavailable";
  return snprintf(out, size,
                  "HTTP/1.1 %d %s\r\nServer: %s\r\nContent-Type: text/html\r\n"
                  "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                  status, reason, serverFor(port), (int)strlen(body), body);
}

static void answerHttp(int id, int port, const Request &r, const int *hits, int nHits) {
  int status = 404;
  char body[520];
  bool fromTrap = false;
  for (int i = 0; i < nHits && !fromTrap; i++)
    fromTrap = trapResponse(hits[i], status, body, sizeof(body));
  if (!fromTrap) {
    const bool root = r.pathLen == 1 && r.path[0] == '/';
    status = root ? 200 : 404;
    strlcpy(body, root ? "<html><body><h1>It works!</h1></body></html>\n"
                       : "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>"
                         "<title>404 Not Found</title></head><body><h1>Not Found</h1><p>The "
                         "requested URL was not found on this server.</p></body></html>\n",
            sizeof(body));
  }
  char reply[800];
  const int len = httpReply(reply, sizeof(reply), port, status, body);
  sendReply(id, reply, min(len, (int)sizeof(reply) - 1));
}

static void handleRequest(int id, int port, const char *from, bool wait, const char *hex) {
  static char buf[CAPTURE + 1];
  int len = 0;
  for (; hex[0] && hex[1] && len < CAPTURE; hex += 2) {
    const char pair[3] = {hex[0], hex[1], 0};
    buf[len++] = (char)strtol(pair, nullptr, 16);
  }
  buf[len] = 0;

  if (port == rotatingPort()) lastRotatingHit = millis();
  Request r;
  parseRequest(buf, len, r);
  int hits[MAX_HITS];
  const int nHits = len ? trapsMatch(r, hits, MAX_HITS) : 0;
  if (wait) answerHttp(id, port, r, hits, nHits);  // reply first: the attacker is waiting

  events++;
  hitsTotal += nHits > 0;

  JsonDocument ev;
  stamp(ev);
  ev["ip"] = from;
  ev["port"] = port;
  ev["service"] = serviceName(port);
  JsonArray ids = ev["traps"].to<JsonArray>();
  Severity worst = SEV_UNKNOWN;
  for (int i = 0; i < nHits; i++) {
    ids.add(trapId(hits[i]));
    if (trapSeverity(hits[i]) > worst) worst = trapSeverity(hits[i]);
  }
  char field[400];
  if (r.methodLen) {
    printable(field, sizeof(field), r.method, r.methodLen);
    ev["method"] = field;
    printable(field, sizeof(field), r.path, r.pathLen);
    ev["path"] = field;
    header(r, "User-Agent", field, sizeof(field));
    if (field[0]) ev["user_agent"] = field;
  }
  ev["bytes"] = len;
  printable(field, sizeof(field), buf, len);
  ev["data"] = field;
  logEvent(ev);

  // Screen: "12:03 80  192.168.1.9  CVE-2021-41773"
  char clock[8] = "--:--";
  if (now()) formatTime(clock, sizeof(clock), "%H:%M", true);
  char what[40];
  if (nHits) {
    strlcpy(what, trapId(hits[0]), sizeof(what));
  } else if (r.methodLen) {
    char path[32];
    printable(path, sizeof(path), r.path, min(r.pathLen, 24));
    snprintf(what, sizeof(what), "%.*s %s", min(r.methodLen, 7), r.method, path);
  } else {
    snprintf(what, sizeof(what), "%s, %d bytes", serviceName(port), len);
  }
  char line[64];
  snprintf(line, sizeof(line), "%s %-4d %-15s %s", clock, port, from, what);
  pushRecent(line, nHits ? severityColor(worst) : TFT_DARKGREY);

  if (nHits) {
    char title[48] = "";
    trapTitle(hits[0], title, sizeof(title));
    snprintf(line, sizeof(line), " %s %s", severityName(worst), title[0] ? title : trapId(hits[0]));
    drawAlert(line, worst >= SEV_HIGH ? TFT_RED : TFT_NAVY);
    beep(worst);
  }
  drawStatus();
}

static void handleRow(char *row) {
  if (row[0] != '$') return;
  char *star = strrchr(row, '*');
  if (!star) return;
  uint8_t sum = 0;
  for (char *p = row + 1; p < star; p++) sum ^= *p;
  if (sum != strtoul(star + 1, nullptr, 16)) return;
  *star = 0;
  // Split on commas without strtok, so an empty last field (no data) is kept.
  char *fields[8] = {};
  int n = 0;
  for (char *p = row + 1; p && n < 8;) {
    fields[n++] = p;
    p = strchr(p, ',');
    if (p) *p++ = 0;
  }
  const char *type = fields[0];

  if (!strcmp(type, "READY")) {
    joined = false;
    if (haveCredentials) sendCredentials();
  } else if (!strcmp(type, "WIFI") && n > 1) {
    joined = false;
    if (!strcmp(fields[1], "lost")) {
      JsonDocument ev;
      stamp(ev);
      ev["event"] = "wifi_lost";
      logEvent(ev);
      pushRecent("Wi-Fi lost, rejoining", TFT_ORANGE);
    }
    if (!strcmp(fields[1], "failed")) {
      text(4, 24, "Wi-Fi join failed", TFT_RED, TFT_BLACK, 4);
      return;
    }
  } else if (!strcmp(type, "IP") && n > 1) {
    if (!joined || strcmp(ip, fields[1])) {
      strlcpy(ip, fields[1], sizeof(ip));
      joined = true;
      lastRotate = millis();
      sendPorts();
      JsonDocument ev;
      stamp(ev);
      ev["event"] = "joined";
      ev["ip"] = ip;
      logEvent(ev);
    }
  } else if (!strcmp(type, "TIME") && n > 1) {
    epochAtBoot = atol(fields[1]) - millis() / 1000;
    drawHeader();
  } else if (!strcmp(type, "LISTEN") && n > 2) {
    if (strcmp(fields[2], "ok")) {
      char s[40];
      snprintf(s, sizeof(s), "port %s could not open", fields[1]);
      pushRecent(s, TFT_ORANGE);
    }
  } else if (!strcmp(type, "REQ") && n > 4) {
    handleRequest(atoi(fields[1]), atoi(fields[2]), fields[3], atoi(fields[4]), n > 5 ? fields[5] : "");
  } else if (!strcmp(type, "BUSY") && n > 2) {
    dropped++;
    if (atoi(fields[1]) == rotatingPort()) lastRotatingHit = millis();
    JsonDocument ev;
    stamp(ev);
    ev["event"] = "dropped";
    ev["ip"] = fields[2];
    ev["port"] = atoi(fields[1]);
    logEvent(ev);
  }
  drawStatus();
}

static void readRadio() {
  static char buf[CAPTURE * 2 + 64];
  static unsigned n = 0;
  while (RTL8720D.available()) {
    const char c = RTL8720D.read();
    if (Serial.dtr()) Serial.write(c);
    if (c == '\r' || c == '\n') {
      buf[n] = 0;
      if (n) handleRow(buf);
      n = 0;
    } else if (n < sizeof(buf) - 1) {
      buf[n++] = c;
    }
  }
}

// ---- main loop -------------------------------------------------------------------------

static void loadingProgress(int loaded) {
  char s[40];
  snprintf(s, sizeof(s), "loading traps... %d", loaded);
  text(4, 54, s, TFT_LIGHTGREY);
}

static bool pressed(int pin) {
  static bool down[64];
  static unsigned long changed[64];
  const bool now = digitalRead(pin) == LOW;
  if (now == down[pin] || millis() - changed[pin] < 30) return false;
  down[pin] = now;
  changed[pin] = millis();
  return now;
}

void setup() {
  Serial.begin(115200);
  pinMode(WIO_KEY_C, INPUT_PULLUP);
  pinMode(WIO_BUZZER, OUTPUT);
  tft.begin();
  tft.setRotation(3);
  tft.fillScreen(TFT_BLACK);
  tft.setTextDatum(TL_DATUM);

  // Hold the radio in reset while the traps load, so its rows do not pile up.
  pinMode(RTL8720D_CHIP_PU, OUTPUT);
  digitalWrite(RTL8720D_CHIP_PU, LOW);

  loadConfig();
  drawHeader();
  drawStatus();
  if (sdOk) trapsLoad(loadingProgress);
  drawHeader();
  drawStatus();
  char s[48];
  snprintf(s, sizeof(s), " %d traps loaded, %d KB RAM", trapsCount(), (int)(trapsMemory() / 1024));
  drawAlert(s, TFT_NAVY);

  JsonDocument ev;
  stamp(ev);
  ev["event"] = "boot";
  ev["sd"] = sdOk;
  ev["traps"] = trapsCount();
  ev["trap_dir"] = trapsDir();
  if (trapsBundleInfo()[0]) ev["bundle"] = trapsBundleInfo();
  ev["trap_ram"] = (int)trapsMemory();
  logEvent(ev);

  RTL8720D.begin(115200);
  digitalWrite(RTL8720D_CHIP_PU, HIGH);
}

// USB lines starting with "!" are for this chip; anything else goes to the radio.
//   !ls <dir>                 names and sizes
//   !cat <file> [from] [len]  file contents (len up to 4096, default 1024)
//   !put <file>               start writing <file>.part (folders must exist: !mkdir)
//   !data <hex>               append bytes; answers "#OK <total>"
//   !end                      close; answers "#DONE <bytes> <crc32 hex>", then renames
//                             <file>.part to <file> (replacing it)
//   !mkdir <dir>   !rm <file>   !rotate [port]
// tools/sdpush.py drives !put/!data/!end from the PC.
static File upload;
static char uploadPath[64];
static uint32_t uploadBytes, uploadCrc;

static uint32_t crc32(uint32_t crc, const uint8_t *p, int n) {
  crc = ~crc;
  while (n--) {
    crc ^= *p++;
    for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320 & -(crc & 1));
  }
  return ~crc;
}

static bool uploadCommand(const char *cmd, char *arg) {
  char part[72];
  snprintf(part, sizeof(part), "%s.part", uploadPath);
  if (!strcmp(cmd, "put") && arg) {
    if (upload) upload.close();
    strlcpy(uploadPath, arg, sizeof(uploadPath));
    snprintf(part, sizeof(part), "%s.part", uploadPath);
    SD.remove(part);
    upload = SD.open(part, FILE_WRITE);
    uploadBytes = uploadCrc = 0;
    Serial.println(upload ? "#OK 0" : "#ERR cannot create file");
  } else if (!strcmp(cmd, "data") && arg) {
    if (!upload) { Serial.println("#ERR no !put"); return true; }
    uint8_t buf[600];
    int n = 0;
    for (const char *h = arg; h[0] && h[1] && n < (int)sizeof(buf); h += 2) {
      const char pair[3] = {h[0], h[1], 0};
      buf[n++] = (uint8_t)strtol(pair, nullptr, 16);
    }
    if ((int)upload.write(buf, n) != n) { Serial.println("#ERR write failed"); return true; }
    uploadBytes += n;
    uploadCrc = crc32(uploadCrc, buf, n);
    Serial.printf("#OK %lu\r\n", (unsigned long)uploadBytes);
  } else if (!strcmp(cmd, "end")) {
    if (!upload) { Serial.println("#ERR no !put"); return true; }
    upload.close();
    SD.remove(uploadPath);
    const bool renamed = SD.rename(part, uploadPath);
    Serial.printf("#DONE %lu %08lx%s\r\n", (unsigned long)uploadBytes, (unsigned long)uploadCrc,
                  renamed ? "" : " (rename failed)");
  } else if (!strcmp(cmd, "rotate")) {  // !rotate [port]: change the rotating port now
    if (!joined || !nRotate) { Serial.println("#ERR not on Wi-Fi"); return true; }
    int next = (rotateIndex + 1) % nRotate;
    for (int i = 0; arg && i < nRotate; i++)
      if (rotatePorts[i] == atoi(arg)) next = i;
    rotateIndex = next;
    lastRotate = millis();
    sendPorts();
    Serial.printf("#OK %d\r\n", rotatePorts[rotateIndex]);
  } else if (!strcmp(cmd, "rm") && arg) {
    Serial.println(SD.remove(arg) ? "#OK" : "#ERR remove failed");
  } else if (!strcmp(cmd, "mkdir") && arg) {
    Serial.println(SD.mkdir(arg) || SD.exists(arg) ? "#OK" : "#ERR mkdir failed");
  } else {
    return false;
  }
  return true;
}

static void usbCommand(char *line) {
  char *arg[4] = {};
  int n = 0;
  for (char *t = strtok(line + 1, " "); t && n < 4; t = strtok(nullptr, " ")) arg[n++] = t;
  if (!n || !sdOk) {
    Serial.println("#ERR no command or no SD card");
    return;
  }
  if (uploadCommand(arg[0], arg[1])) return;
  if (!arg[1]) {
    Serial.println("#ERR usage: !ls <dir> | !cat <file> [from] [len] | !put/!data/!end | !mkdir | !rm");
    return;
  }
  File f = SD.open(arg[1], FILE_READ);
  if (!f) {
    Serial.printf("#ERR cannot open %s\r\n", arg[1]);
    return;
  }
  if (!strcmp(arg[0], "ls") && f.isDirectory()) {
    int count = 0;
    for (File e = f.openNextFile(); e; e = f.openNextFile(), count++) {
      Serial.printf("#LS %s %s %lu\r\n", e.isDirectory() ? "dir " : "file", e.name(),
                    (unsigned long)(e.isDirectory() ? 0 : e.size()));
      e.close();
    }
    Serial.printf("#LS end %d entries\r\n", count);
  } else if (!strcmp(arg[0], "cat") && !f.isDirectory()) {
    unsigned long left = arg[3] ? min(atol(arg[3]), 4096L) : 1024;
    if (arg[2]) f.seek(atol(arg[2]));
    Serial.printf("#CAT %s size %lu\r\n", arg[1], (unsigned long)f.size());
    while (left-- && f.available()) Serial.write(f.read());
    Serial.print("\r\n#CAT end\r\n");
  } else {
    Serial.println("#ERR not a directory / not a file");
  }
  f.close();
}

static void readUsb() {
  static char line[1100];  // "!data " + 512 bytes as hex
  static unsigned n = 0;
  static bool local = false;  // current line starts with "!"
  while (Serial.available()) {
    const char c = Serial.read();
    if (n == 0) local = c == '!';
    if (!local) {
      RTL8720D.write(c);
      if (c == '\n') n = 0; else n++;
      continue;
    }
    if (c == '\r' || c == '\n') {
      line[n] = 0;
      if (n) usbCommand(line);
      n = 0;
    } else if (n < sizeof(line) - 1) {
      line[n++] = c;
    }
  }
}

void loop() {
  readRadio();
  readUsb();

  if (pressed(WIO_KEY_C)) {
    muted = !muted;
    drawHeader();
  }
  if (secondBeepAt && (long)(millis() - secondBeepAt) >= 0) {
    secondBeepAt = 0;
    if (!muted) tone(WIO_BUZZER, 4000, 220);
  }
  if (joined && nRotate && rotateMs && millis() - lastRotate >= rotateMs && !held()) {
    lastRotate = millis();
    rotateIndex = (rotateIndex + 1) % nRotate;
    sendPorts();
    JsonDocument ev;
    stamp(ev);
    ev["event"] = "ports";
    ev["ports"] = portText;
    logEvent(ev);
  }
  static unsigned long lastTick = 0;
  if (millis() - lastTick > 30000) {
    lastTick = millis();
    drawHeader();
    drawStatus();
  }
}
