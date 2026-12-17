// The app (app.h): the decoys ("the radio" below; a separate chip on the Wio) accept
// connections; this side decides what they are, answers HTTP, and records every
// event in /logs/YYYY-MM-DD.jsonl.
//
// Rows from the decoys are relayed to USB; lines typed on USB go to the decoys.
// SD card files: docs/DESIGN.md. Protocol: the comment at the top of decoys.cpp.
#include "app.h"

#include <ArduinoJson.h>
#include <time.h>

#include "alerts.h"
#include "storage.h"
#include "text.h"
#include "traps.h"
#include "update.h"
#include "update_key.h"

static AppBoard board;

// Event documents come from this static pool first, and from the heap only when it is
// full: an event is often built while a TLS connection (an alert going out) holds most
// of the heap (~45 KB on the ESP32), and a failed allocation would log "{}". One
// document is alive at a time; the pool is reused once all its blocks are freed.
class EventPool : public ArduinoJson::Allocator {
 public:
  void *allocate(size_t size) override {
    const size_t need = padded(size) + HEADER;
    if (top + need > sizeof(pool)) return malloc(size);
    uint8_t *block = pool + top;
    *(size_t *)block = size;
    top += need;
    live++;
    return block + HEADER;
  }
  void deallocate(void *p) override {
    if (!mine(p)) return free(p);
    if (--live == 0) top = 0;
  }
  void *reallocate(void *p, size_t size) override {
    if (!p) return allocate(size);
    if (!mine(p)) return realloc(p, size);
    uint8_t *block = (uint8_t *)p - HEADER;
    const size_t old = *(size_t *)block;
    if (block + HEADER + padded(old) == pool + top && block + HEADER + padded(size) <= pool + sizeof(pool)) {
      top = block + HEADER + padded(size) - pool;  // the last block grows or shrinks in place
      *(size_t *)block = size;
      return p;
    }
    void *moved = allocate(size);
    if (!moved) return nullptr;
    memcpy(moved, p, old < size ? old : size);
    deallocate(p);
    return moved;
  }

 private:
  static const size_t HEADER = 8;
  static size_t padded(size_t n) { return (n + 7) & ~(size_t)7; }
  bool mine(void *p) const { return p >= pool && p < pool + sizeof(pool); }
  alignas(8) uint8_t pool[6144];
  size_t top = 0;
  int live = 0;
};
static EventPool eventPool;

// Defined further down, used earlier.
static void loadAlerts();
static void restoreState();
static void queueAlert(const AlertEvent &e);
static void queueNotice();
static int openRotating();

static const int CAPTURE = 768;    // the radio never sends more per request
static const int CHUNK = 300;      // reply bytes per $SEND row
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
static char nodeName[32] = "";  // honeypot.json "name", else alerts.json "name"
static long utcOffset = 0;  // seconds
// Where signed trap updates are published (update.json, update.sig, bundle.jsonl).
static char updateUrl[160] =
    "https://raw.githubusercontent.com/codemonkeybr/watchgoose/main/sdcard/cves/";
static unsigned long updateEveryMs = 24UL * 3600 * 1000;  // 0: never
static bool localZone = false;

static void readPorts(JsonArray list, int *out, int &n, int max) {
  if (list.isNull()) return;
  n = 0;
  for (int p : list)
    if (n < max && p > 0) out[n++] = p;
}

static void loadConfig() {
  sdOk = board.sdBegin();
  if (!sdOk) return;
  JsonDocument doc;
  File f = SD.open("/config/wifi.json", FILE_READ);
  if (f && !deserializeJson(doc, f) && doc["ssid"].is<const char *>()) {
    strlcpy(ssid, doc["ssid"], sizeof(ssid));
    strlcpy(password, doc["password"] | "", sizeof(password));
    haveCredentials = ssid[0] != 0;
  }
  if (f) f.close();
  loadAlerts();
  // Optional: {"fixed":[80,23,22],"rotate":[...],"rotate_minutes":30,
  //            "timezone":"CST6", "update_url":"https://...", "update_hours":24}
  f = SD.open("/config/honeypot.json", FILE_READ);
  if (f && !deserializeJson(doc, f)) {
    readPorts(doc["fixed"], fixedPorts, nFixed, 3);
    readPorts(doc["rotate"], rotatePorts, nRotate, 12);
    rotateMs = (doc["rotate_minutes"] | 10) * 60000UL;
    holdMs = (doc["hold_minutes"] | 10) * 60000UL;
    utcOffset = (doc["utc_offset_minutes"] | 0) * 60L;
    uiSetSleep((doc["screen_sleep_minutes"] | 0) * 60000UL);
    strlcpy(nodeName, doc["name"] | "", sizeof(nodeName));
    if (doc["update_url"].is<const char *>()) strlcpy(updateUrl, doc["update_url"], sizeof(updateUrl));
    updateEveryMs = (doc["update_hours"] | 24) * 3600000UL;
    const char *zone = doc["timezone"];  // e.g. "CST6": UTC-6 all year
    if (zone && *zone) {
      setenv("TZ", zone, 1);
      tzset();
      localZone = true;
    }
  }
  if (f) f.close();
  restoreState();  // after honeypot.json: it may change the rotating ports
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

// ---- state shown on screen ---------------------------------------------------------

static bool joined = false, muted = false;
static char ip[16] = "";
static char portText[48] = "";
static int events = 0, hitsTotal = 0, dropped = 0;
static int rotateIndex = 0;

// A newly installed bundle, shown until someone dismisses it (kept in /state.json).
static struct {
  uint32_t version;  // 0: nothing to announce
  int traps, delta;
  char at[16];
} news;

// /state.json remembers which rotating port was open, so after a restart the goose
// goes on with the next one instead of always starting from the first: every port
// gets its turn even when the board is restarted often. Written on each rotation
// (at most every few minutes); an unreadable file just means starting over.
static const char *STATE_FILE = "/state.json";

static void saveState() {
  if (!sdOk) return;
  JsonDocument doc;
  doc["rotate_index"] = rotateIndex;
  doc["rotate_port"] = nRotate ? rotatePorts[rotateIndex % nRotate] : 0;
  if (news.version) {
    doc["news"]["version"] = news.version;
    doc["news"]["traps"] = news.traps;
    doc["news"]["delta"] = news.delta;
    doc["news"]["at"] = news.at;
  }
  File f = SD.open(STATE_FILE, FILE_WRITE);
  if (!f) return;
  serializeJson(doc, f);
  f.close();
}

static void restoreState() {
  if (!sdOk) return;
  File f = SD.open(STATE_FILE, FILE_READ);
  if (!f) return saveState();  // first boot: remember the start, so the next boot moves on
  JsonDocument doc;
  const bool ok = !deserializeJson(doc, f);
  f.close();
  if (ok && (news.version = doc["news"]["version"] | 0UL)) {
    news.traps = doc["news"]["traps"] | 0;
    news.delta = doc["news"]["delta"] | 0;
    strlcpy(news.at, doc["news"]["at"] | "", sizeof(news.at));
    uiTrapsUpdated(news.version, news.traps, news.delta, news.at);
  }
  if (ok && nRotate && doc["rotate_index"].is<int>()) rotateIndex = ((doc["rotate_index"].as<int>() + openRotating()) % nRotate + nRotate) % nRotate;
  saveState();  // a restart loop still walks through the ports
}
static unsigned long lastRotate = 0;
static unsigned long lastRotatingHit = 0;  // 0: no traffic since it opened

static bool held() { return lastRotatingHit && millis() - lastRotatingHit < holdMs; }
static char lastUpdate[40] = "";
static long radioHeap = -1;
static unsigned long bootReadyAt = 0;  // when to leave the boot screen
static int rssi = 0;


// ---- buzzer --------------------------------------------------------------------

static unsigned long secondBeepAt = 0;

static void beep(Severity s) {
  if (muted) return;
  board.beep(s >= SEV_HIGH ? 220 : 140);
  if (s >= SEV_HIGH) secondBeepAt = millis() + 320;
}

// ---- radio link ------------------------------------------------------------------

static void sendRow(const char *body) {
  uint8_t sum = 0;
  for (const char *p = body; *p; p++) sum ^= *p;
  char tail[6];
  snprintf(tail, sizeof(tail), "*%02X\n", sum);
  board.link->print('$');
  board.link->print(body);
  board.link->print(tail);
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

// The rotating ports open now are the board's `rotating` entries from rotateIndex on.
static int openRotating() { return min(constrain(board.rotating, 1, 2), nRotate); }

static int rotatingPort(int i) { return rotatePorts[(rotateIndex + i) % nRotate]; }

static bool isRotating(int port) {
  for (int i = 0; i < openRotating(); i++)
    if (port == rotatingPort(i)) return true;
  return false;
}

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
  for (int i = 0; i < openRotating(); i++) {
    snprintf(p, sizeof(p), ",%d", rotatingPort(i));
    strlcat(body, p, sizeof(body));
    snprintf(p, sizeof(p), "[%d]", rotatingPort(i));
    strlcat(portText, p, sizeof(portText));
  }
  sendRow(body);
  uint16_t shown[5], next[2] = {0, 0};
  int n = 0;
  for (int i = 0; i < nFixed && n < 5; i++) shown[n++] = fixedPorts[i];
  const int k = openRotating(), rotating = k ? n : -1;
  for (int i = 0; i < k && n < 5; i++) shown[n++] = rotatingPort(i);
  for (int i = 0; i < k && nRotate > k; i++) next[i] = rotatingPort(k + i);
  uiSetPorts(shown, n, rotating, next);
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



static void logEvent(JsonDocument &ev) {
  if (board.usbOpen()) {  // live feed on USB: "#EV {...}"
    board.usb->print("\r\n#EV ");
    serializeJson(ev, *board.usb);
    board.usb->print("\r\n");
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
  const int len = httpReply(reply, sizeof(reply), serverFor(port), status, body);
  sendReply(id, reply, min(len, (int)sizeof(reply) - 1));
}

static void handleRequest(int id, int port, const char *from, bool wait, const char *hex) {
  static char buf[CAPTURE + 1];
  const int len = hexDecode(hex, buf, CAPTURE);
  buf[len] = 0;

  if (isRotating(port)) lastRotatingHit = millis();
  Request r;
  parseRequest(buf, len, r);
  int hits[MAX_HITS];
  const int nHits = len ? trapsMatch(r, hits, MAX_HITS) : 0;
  if (wait) answerHttp(id, port, r, hits, nHits);  // reply first: the attacker is waiting

  events++;
  hitsTotal += nHits > 0;

  Severity worst = SEV_UNKNOWN;
  for (int i = 0; i < nHits; i++)
    if (trapSeverity(hits[i]) > worst) worst = trapSeverity(hits[i]);

  // The same event, flattened for remote alerts (core/src/alerts.h).
  static AlertEvent ae;
  memset(&ae, 0, sizeof(ae));
  if (now()) {
    formatTime(ae.utc, sizeof(ae.utc), "%Y-%m-%d %H:%M:%S", false);
    formatTime(ae.local, sizeof(ae.local), "%Y-%m-%d %H:%M:%S", true);
  }
  strlcpy(ae.src, from, sizeof(ae.src));
  strlcpy(ae.dst, ip, sizeof(ae.dst));
  ae.dstPort = port;
  strlcpy(ae.service, serviceName(port), sizeof(ae.service));
  ae.severity = nHits ? worst : 0;
  if (nHits) {
    strlcpy(ae.trap, trapId(hits[0]), sizeof(ae.trap));
    trapTitle(hits[0], ae.title, sizeof(ae.title));
  }
  if (r.methodLen) {
    printable(ae.method, sizeof(ae.method), r.method, r.methodLen);
    printable(ae.path, sizeof(ae.path), r.path, r.pathLen);
    headerValue(r, "User-Agent", ae.userAgent, sizeof(ae.userAgent));
    headerValue(r, "Host", ae.host, sizeof(ae.host));
  }
  extractLogin(ae.service, buf, len, ae.user, sizeof(ae.user), ae.pass, sizeof(ae.pass));

  JsonDocument ev(&eventPool);
  stamp(ev);
  ev["ip"] = from;
  ev["port"] = port;
  ev["service"] = serviceName(port);
  JsonArray ids = ev["traps"].to<JsonArray>();
  for (int i = 0; i < nHits; i++) ids.add(trapId(hits[i]));
  char field[400];
  if (r.methodLen) {
    printable(field, sizeof(field), r.method, r.methodLen);
    ev["method"] = field;
    printable(field, sizeof(field), r.path, r.pathLen);
    ev["path"] = field;
    headerValue(r, "User-Agent", field, sizeof(field));
    if (field[0]) ev["user_agent"] = field;
  }
  if (ae.user[0] || ae.pass[0]) {
    ev["username"] = ae.user;
    ev["password"] = ae.pass;
  }
  ev["bytes"] = len;
  printable(field, sizeof(field), buf, len);
  ev["data"] = field;
  logEvent(ev);
  queueAlert(ae);

  UiEvent ue = {};
  if (now()) formatTime(ue.clock, sizeof(ue.clock), "%H:%M", true);
  strlcpy(ue.src, from, sizeof(ue.src));
  ue.port = port;
  strlcpy(ue.service, serviceName(port), sizeof(ue.service));
  ue.severity = ae.severity;
  strlcpy(ue.trap, ae.trap, sizeof(ue.trap));
  strlcpy(ue.title, ae.title, sizeof(ue.title));
  strlcpy(ue.method, ae.method, sizeof(ue.method));
  strlcpy(ue.path, ae.path, sizeof(ue.path));
  strlcpy(ue.userAgent, ae.userAgent, sizeof(ue.userAgent));
  strlcpy(ue.user, ae.user, sizeof(ue.user));
  strlcpy(ue.pass, ae.pass, sizeof(ue.pass));
  uiEvent(ue);
  if (nHits) beep(worst);
}

// ---- online trap updates ------------------------------------------------------
// Every update_hours (first one a minute after joining, or now with !update): fetch
// update.json and update.sig, check the signature against UPDATE_KEY and the version
// against the installed one, then stream the bundle to <bundle>.part while hashing
// it, and swap it in only if size and SHA-512 match. See core/src/update.h.

enum UpdateStage : uint8_t { UP_IDLE, UP_META, UP_SIG, UP_BUNDLE };

static struct {
  UpdateStage stage;
  int id;
  Url url;
  char meta[1024];
  int metaLen;
  uint8_t sig[64];
  int sigLen;
  UpdateInfo info;
  BundleHash hash;
  uint32_t got;
  unsigned long last;
  char dir[16];
} up;
static File upPart;
static int nextDownloadId = 1;
static uint32_t installedVersion = 0;
static unsigned long nextUpdateAt = 0;  // 0: not scheduled

static void cardPath(char *out, size_t size, const char *name, const char *suffix = "") {
  snprintf(out, size, "%s/%s%s", up.dir, name, suffix);
}

static uint32_t readInstalledVersion() {
  char path[48];
  snprintf(path, sizeof(path), "%s/update.json", trapsDir()[0] ? trapsDir() : "/cves");
  File f = SD.open(path, FILE_READ);
  if (!f) return 0;
  char buf[512];
  const int n = f.read((uint8_t *)buf, sizeof(buf));
  f.close();
  UpdateInfo info;
  return n > 0 && updateParse(buf, n, info) ? info.version : 0;
}

static void updateRequest(const char *name) {
  up.id = nextDownloadId++;
  up.last = millis();
  char body[240];
  snprintf(body, sizeof(body), "GET,%d,%d,%d,%s,%s%s", up.id, up.url.tls ? 1 : 0, up.url.port,
           up.url.host, up.url.path, name);
  sendRow(body);
}

static void updateFinish(const char *result, uint16_t color) {
  if (upPart) upPart.close();
  if (up.stage == UP_BUNDLE) {  // rejected or failed download: never leave it behind
    char part[64];
    cardPath(part, sizeof(part), up.info.bundle, ".part");
    SD.remove(part);
  }
  JsonDocument ev(&eventPool);
  stamp(ev);
  ev["event"] = "update";
  ev["result"] = result;
  ev["installed"] = installedVersion;
  if (up.info.version) ev["offered"] = up.info.version;
  logEvent(ev);
  char line[60];
  snprintf(line, sizeof(line), "traps update: %s", result);
  if (color != TFT_GREEN) uiNotice(line, color);  // an install has its own banner
  strlcpy(lastUpdate, result, sizeof(lastUpdate));
  up.stage = UP_IDLE;
  nextUpdateAt = updateEveryMs ? millis() + updateEveryMs : 0;
}

static void updateStart() {
  memset(up.meta, 0, sizeof(up.meta));
  up.metaLen = up.sigLen = 0;
  up.got = 0;
  memset(&up.info, 0, sizeof(up.info));
  strlcpy(up.dir, trapsDir()[0] ? trapsDir() : "/cves", sizeof(up.dir));
  bool keySet = false;
  for (uint8_t b : UPDATE_KEY) keySet |= b != 0;
  if (!keySet) return updateFinish("off, no signing key in firmware", TFT_DARKGREY);
  if (!parseUrl(updateUrl, up.url)) return updateFinish("bad update_url", TFT_ORANGE);
  up.stage = UP_META;
  updateRequest("update.json");
}

// A new bundle is in: on the screen until dismissed, and to the alert targets.
static void announceUpdate(int delta) {
  news.version = installedVersion;
  news.traps = trapsCount();
  news.delta = delta;
  news.at[0] = 0;
  if (now()) formatTime(news.at, sizeof(news.at), "%b %d %H:%M", true);
  saveState();
  uiTrapsUpdated(news.version, news.traps, news.delta, news.at);
  queueNotice();
}

static void updateInstall() {
  char bundle[48], part[56], prev[56], path[48];
  cardPath(bundle, sizeof(bundle), up.info.bundle);
  cardPath(part, sizeof(part), up.info.bundle, ".part");
  cardPath(prev, sizeof(prev), up.info.bundle, ".prev");
  SD.remove(prev);
  if (SD.exists(bundle) && !SD.rename(bundle, prev)) return updateFinish("failed: keep old", TFT_ORANGE);
  if (!SD.rename(part, bundle)) {
    SD.rename(prev, bundle);  // put the old one back
    return updateFinish("failed: swap", TFT_ORANGE);
  }
  // Keep the signed description of what is installed, for the next version check.
  cardPath(path, sizeof(path), "update.json");
  SD.remove(path);
  File f = SD.open(path, FILE_WRITE);
  if (f) {
    f.write((const uint8_t *)up.meta, up.metaLen);
    f.close();
  }
  cardPath(path, sizeof(path), "update.sig");
  SD.remove(path);
  f = SD.open(path, FILE_WRITE);
  if (f) {
    f.write(up.sig, 64);
    f.close();
  }
  installedVersion = up.info.version;
  const int before = trapsCount();
  trapsLoad(nullptr);
  announceUpdate(trapsCount() - before);
  char result[48];
  snprintf(result, sizeof(result), "installed v%lu, %d traps", (unsigned long)installedVersion,
           trapsCount());
  updateFinish(result, TFT_GREEN);
}

static void updateDone() {
  if (up.stage == UP_META) {
    up.stage = UP_SIG;
    updateRequest("update.sig");
  } else if (up.stage == UP_SIG) {
    if (up.sigLen != 64) return updateFinish("failed: no signature", TFT_ORANGE);
    const UpdateResult r = updateCheck(up.meta, up.metaLen, up.sig, UPDATE_KEY, up.info);
    if (r == UPDATE_BAD_SIGNATURE) return updateFinish("REJECTED: bad signature", TFT_RED);
    if (r != UPDATE_OK) return updateFinish("REJECTED: bad update.json", TFT_RED);
    if (strcmp(up.info.bundle, "bundle.jsonl")) return updateFinish("REJECTED: bundle name", TFT_RED);
    if (up.info.version <= installedVersion) return updateFinish("up to date", TFT_DARKGREY);
    char part[56];
    SD.mkdir(up.dir);
    cardPath(part, sizeof(part), up.info.bundle, ".part");
    SD.remove(part);
    upPart = SD.open(part, FILE_WRITE);
    if (!upPart) return updateFinish("failed: SD card", TFT_ORANGE);
    hashStart(up.hash);
    up.stage = UP_BUNDLE;
    updateRequest(up.info.bundle);
  } else if (up.stage == UP_BUNDLE) {
    upPart.close();
    uint8_t digest[64];
    hashFinish(up.hash, digest);
    if (up.got != up.info.size || memcmp(digest, up.info.sha512, 64))
      return updateFinish("REJECTED: bundle does not match", TFT_RED);
    updateInstall();
  }
}

// $HEAD / $DATA / $DONE / $FAIL for the current download.
static void updateRow(const char *type, char **fields, int n) {
  if (up.stage == UP_IDLE || n < 2 || atoi(fields[1]) != up.id) return;
  up.last = millis();
  if (!strcmp(type, "HEAD") && n > 3) {
    const int status = atoi(fields[2]);
    const long length = atol(fields[3]);
    if (status != 200) {
      char result[40];
      snprintf(result, sizeof(result), "failed: HTTP %d", status);
      sendRow(("ABORT," + String(up.id)).c_str());
      return updateFinish(result, TFT_ORANGE);
    }
    if (up.stage == UP_BUNDLE && length >= 0 && (uint32_t)length != up.info.size) {
      sendRow(("ABORT," + String(up.id)).c_str());
      return updateFinish("REJECTED: wrong size", TFT_RED);
    }
  } else if (!strcmp(type, "DATA") && n > 2) {
    char buf[256];
    const int len = hexDecode(fields[2], buf, sizeof(buf));
    if (up.stage == UP_META) {
      if (up.metaLen + len >= (int)sizeof(up.meta)) {
        sendRow(("ABORT," + String(up.id)).c_str());
        return updateFinish("REJECTED: update.json too big", TFT_RED);
      }
      memcpy(up.meta + up.metaLen, buf, len);
      up.metaLen += len;
    } else if (up.stage == UP_SIG) {
      const int room = 64 - up.sigLen;
      if (len > room) {
        sendRow(("ABORT," + String(up.id)).c_str());
        return updateFinish("REJECTED: signature too big", TFT_RED);
      }
      memcpy(up.sig + up.sigLen, buf, len);
      up.sigLen += len;
    } else if (up.stage == UP_BUNDLE) {
      if (up.got + len > up.info.size || (int)upPart.write((const uint8_t *)buf, len) != len) {
        sendRow(("ABORT," + String(up.id)).c_str());
        return updateFinish(up.got + len > up.info.size ? "REJECTED: bundle too big" : "failed: SD write",
                            up.got + len > up.info.size ? TFT_RED : TFT_ORANGE);
      }
      hashAdd(up.hash, (const uint8_t *)buf, len);
      up.got += len;
    }
    char ack[16];
    snprintf(ack, sizeof(ack), "ACK,%d", up.id);
    sendRow(ack);
  } else if (!strcmp(type, "DONE")) {
    updateDone();
  } else if (!strcmp(type, "FAIL")) {
    char result[48];
    snprintf(result, sizeof(result), "failed: %s", n > 2 ? fields[2] : "?");
    updateFinish(result, TFT_ORANGE);
  }
}

// ---- remote alerts ---------------------------------------------------------------
// /config/alerts.json (core/src/alerts.h). Each event that passes a target's
// min_severity and the limiter is queued; one POST at a time goes through the radio,
// never while a trap update is downloading. A failed POST is retried twice, 30 s apart.

static const int ALERT_QUEUE = 6;
static AlertConfig alertCfg;
static bool alertsOn = false;
static AlertLimiter limiter;
static struct Pending {
  AlertEvent e;
  uint8_t mask;   // targets still to send to
  uint8_t tries;  // failures for the current target
} alertQueue[ALERT_QUEUE];
static int alertHead = 0, alertCount = 0;
static struct {
  bool busy;
  int id, target, status;
  unsigned long last, retryAt;
} al;
static int alertsSent = 0, alertsFailed = 0;

static void loadAlerts() {
  alertsOn = false;
  File f = SD.open("/config/alerts.json", FILE_READ);
  if (!f) return;
  static char buf[2048];
  const int n = f.read((uint8_t *)buf, sizeof(buf));
  f.close();
  alertsOn = n > 0 && n < (int)sizeof(buf) && parseAlertConfig(buf, n, alertCfg);
  limiterReset(limiter);
}

static void pushAlert(const AlertEvent &e, uint8_t mask, int repeats);

static void queueAlert(const AlertEvent &e) {
  if (!alertsOn) return;
  uint8_t mask = 0;
  for (int i = 0; i < alertCfg.count; i++)
    if (e.severity >= alertCfg.targets[i].minSeverity) mask |= 1 << i;
  if (!mask) return;
  int repeats;
  if (!limiterAdmit(limiter, e.src, e.trap[0] ? e.trap : e.service, millis() / 1000, alertCfg.maxPerHour,
                    repeats))
    return;
  pushAlert(e, mask, repeats);
}

static void pushAlert(const AlertEvent &e, uint8_t mask, int repeats) {
  if (alertCount == ALERT_QUEUE) {  // full: the oldest goes
    if (al.busy) return;            // ...unless it is being sent right now
    alertHead = (alertHead + 1) % ALERT_QUEUE;
    alertCount--;
    alertsFailed++;
  }
  Pending &p = alertQueue[(alertHead + alertCount) % ALERT_QUEUE];
  p.e = e;
  p.e.repeats = repeats;
  p.mask = mask;
  p.tries = 0;
  alertCount++;
}

// "New traps" to every target that wants it, whatever its min_severity and outside the
// hourly cap: it happens at most once per update check.
static void queueNotice() {
  if (!alertsOn) return;
  uint8_t mask = 0;
  for (int i = 0; i < alertCfg.count; i++)
    if (alertCfg.targets[i].updates && alertCfg.targets[i].format != FMT_OPENCANARY) mask |= 1 << i;
  if (!mask) return;
  AlertEvent e = {};
  e.notice = true;
  const unsigned long day = news.version / 100;  // YYYYMMDD
  const int n = snprintf(e.title, sizeof(e.title), "new traps %04lu-%02lu-%02lu: %d in total", day / 10000,
                         day / 100 % 100, day % 100, news.traps);
  if (news.delta && n < (int)sizeof(e.title)) snprintf(e.title + n, sizeof(e.title) - n, " (%+d)", news.delta);
  if (now()) {
    formatTime(e.utc, sizeof(e.utc), "%Y-%m-%d %H:%M:%S", false);
    formatTime(e.local, sizeof(e.local), "%Y-%m-%d %H:%M:%S", true);
  }
  pushAlert(e, mask, 0);
}

static const char *formatName(AlertFormat f) {
  return f == FMT_NTFY ? "ntfy" : f == FMT_TELEGRAM ? "telegram" : f == FMT_OPENCANARY ? "opencanary" : "json";
}

// permanent: a 4xx (bad token, bad URL) will not get better by trying again; 429
// (rate limited) and everything else might.
static void alertFinish(const char *failure, bool permanent = false) {
  al.busy = false;
  Pending &p = alertQueue[alertHead];
  const uint8_t bit = 1 << al.target;
  if (!failure) {
    p.mask &= ~bit;
    p.tries = 0;
    alertsSent++;
  } else {
    p.tries++;
    JsonDocument ev(&eventPool);  // never log the URL or token: they are secrets
    stamp(ev);
    ev["event"] = "alert_failed";
    ev["target"] = formatName(alertCfg.targets[al.target].format);
    ev["reason"] = failure;
    ev["try"] = p.tries;
    logEvent(ev);
    if (p.tries >= 3 || permanent) {
      p.mask &= ~bit;
      p.tries = 0;
      alertsFailed++;
    } else {
      al.retryAt = millis() + 30000;
    }
  }
  if (!p.mask) {
    alertHead = (alertHead + 1) % ALERT_QUEUE;
    alertCount--;
  }
}

static void alertSendNext() {
  Pending &p = alertQueue[alertHead];
  int t = 0;
  while (t < alertCfg.count && !(p.mask & (1 << t))) t++;
  if (t >= alertCfg.count) {  // nothing left for this one
    alertHead = (alertHead + 1) % ALERT_QUEUE;
    alertCount--;
    return;
  }
  const AlertTarget &target = alertCfg.targets[t];
  static AlertRequest req;
  al.target = t;
  if (!buildAlert(target, alertCfg.name, p.e, req)) {
    p.tries = 2;  // will not fit next time either
    return alertFinish("too long");
  }
  static char row[2600];
  al.id = nextDownloadId++;
  snprintf(row, sizeof(row), "POST,%d,%d,%d,%s,%s,", al.id, target.url.tls ? 1 : 0, target.url.port,
           target.url.host, req.path);
  appendHex(row, sizeof(row), (const uint8_t *)req.headers, strlen(req.headers));
  strlcat(row, ",", sizeof(row));
  appendHex(row, sizeof(row), (const uint8_t *)req.body, strlen(req.body));
  al.busy = true;
  al.status = 0;
  al.last = millis();
  sendRow(row);
}

// $HEAD / $DONE / $FAIL for the alert being sent.
static void alertRow(const char *type, char **fields, int n) {
  if (!al.busy || n < 2 || atoi(fields[1]) != al.id) return;
  al.last = millis();
  if (!strcmp(type, "HEAD") && n > 2) {
    al.status = atoi(fields[2]);
  } else if (!strcmp(type, "DONE")) {
    char failure[96];
    snprintf(failure, sizeof(failure), "HTTP %d", al.status);
    if (n > 3 && fields[3][0]) {  // the server's explanation, e.g. Telegram's description
      char raw[121], text[80];
      const int len = hexDecode(fields[3], raw, 120);
      printable(text, sizeof(text), raw, len);
      snprintf(failure, sizeof(failure), "HTTP %d: %s", al.status, text);
    }
    const bool ok = al.status >= 200 && al.status < 300;
    alertFinish(ok ? nullptr : failure, al.status >= 400 && al.status < 500 && al.status != 429);
  } else if (!strcmp(type, "FAIL")) {
    alertFinish(n > 2 ? fields[2] : "failed");
  }
}

static void handleRow(char *row) {
  char *fields[8] = {};
  const int n = splitRow(row, fields, 8);
  if (n < 1) return;
  const char *type = fields[0];

  if (!strcmp(type, "READY")) {
    joined = false;
    if (haveCredentials) sendCredentials();
  } else if (!strcmp(type, "WIFI") && n > 1) {
    joined = false;
    if (!strcmp(fields[1], "lost")) {
      JsonDocument ev(&eventPool);
      stamp(ev);
      ev["event"] = "wifi_lost";
      logEvent(ev);
      uiNotice("Wi-Fi lost, rejoining", TFT_ORANGE);
    }
    uiSetNetwork(false, ip);
    if (!strcmp(fields[1], "failed")) uiBootStep(BOOT_WIFI, STEP_FAIL, "could not join");
  } else if (!strcmp(type, "IP") && n > 1) {
    if (n > 2) radioHeap = atol(fields[2]);
    if (n > 3) rssi = atoi(fields[3]);
    if (!joined || strcmp(ip, fields[1])) {
      uiBootStep(BOOT_WIFI, STEP_OK, fields[1]);
      uiBootStep(BOOT_PORTS, STEP_BUSY, "opening");
      if (!now()) uiBootStep(BOOT_TIME, STEP_BUSY, "asking NTP");
      strlcpy(ip, fields[1], sizeof(ip));
      joined = true;
      lastRotate = millis();
      sendPorts();
      if (!nextUpdateAt && updateEveryMs) nextUpdateAt = millis() + 60000;
      JsonDocument ev(&eventPool);
      stamp(ev);
      ev["event"] = "joined";
      ev["ip"] = ip;
      logEvent(ev);
      uiSetNetwork(true, ip);
    }
  } else if (!strcmp(type, "TIME") && n > 1) {
    epochAtBoot = atol(fields[1]) - millis() / 1000;
    char hhmm[8];
    formatTime(hhmm, sizeof(hhmm), "%H:%M", true);
    uiBootStep(BOOT_TIME, STEP_OK, hhmm);
  } else if (!strcmp(type, "LISTEN") && n > 2) {
    static int opened = 0;
    if (strcmp(fields[2], "ok")) {
      char s[40];
      snprintf(s, sizeof(s), "port %s could not open", fields[1]);
      uiNotice(s, TFT_ORANGE);
    } else if (++opened >= nFixed + (nRotate ? 1 : 0)) {
      uiBootStep(BOOT_PORTS, STEP_OK, portText);
      bootReadyAt = millis() + 1500;  // let the finished checklist show for a moment
    }
  } else if (!strcmp(type, "REQ") && n > 4) {
    handleRequest(atoi(fields[1]), atoi(fields[2]), fields[3], atoi(fields[4]), n > 5 ? fields[5] : "");
  } else if (!strcmp(type, "HEAD") || !strcmp(type, "DATA") || !strcmp(type, "DONE") ||
             !strcmp(type, "FAIL")) {
    updateRow(type, fields, n);
    alertRow(type, fields, n);
    return;  // a download is many rows: no redraw for each
  } else if (!strcmp(type, "BUSY") && n > 2) {
    dropped++;
    if (isRotating(atoi(fields[1]))) lastRotatingHit = millis();
    JsonDocument ev(&eventPool);
    stamp(ev);
    ev["event"] = "dropped";
    ev["ip"] = fields[2];
    ev["port"] = atoi(fields[1]);
    logEvent(ev);
  }
}

static void readRadio() {
  static char buf[CAPTURE * 2 + 64];
  static unsigned n = 0;
  const bool relay = board.usbOpen();
  while (board.link->available()) {
    const char c = board.link->read();
    if (relay) board.usb->write(c);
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
  char s[16];
  snprintf(s, sizeof(s), "%d", loaded);
  uiBootStep(BOOT_TRAPS, STEP_BUSY, s);
}

void appBegin(const AppBoard &b) {
  board = b;
  uiBootStep(BOOT_SD, STEP_BUSY, "");
  loadConfig();
  uiBootStep(BOOT_SD, sdOk ? STEP_OK : STEP_FAIL, sdOk ? "" : "no card");
  if (!sdOk) {
    uiBootStep(BOOT_CONFIG, STEP_SKIP, "");
  } else {
    char s[48];
    if (alertsOn) snprintf(s, sizeof(s), "%s, %d alert%s", haveCredentials ? "Wi-Fi" : "no Wi-Fi", alertCfg.count,
                           alertCfg.count > 1 ? "s" : "");
    else snprintf(s, sizeof(s), "%s", haveCredentials ? "Wi-Fi" : "no wifi.json");
    uiBootStep(BOOT_CONFIG, haveCredentials ? STEP_OK : STEP_FAIL, s);
  }
  if (!nodeName[0] && alertsOn) strlcpy(nodeName, alertCfg.name, sizeof(nodeName));
  if (nodeName[0]) uiSetName(nodeName);
  uiSetMuted(muted);
  if (sdOk) {
    uiBootStep(BOOT_TRAPS, STEP_BUSY, "0");
    trapsLoad(loadingProgress);
    char s[32];
    snprintf(s, sizeof(s), "%d loaded", trapsCount());
    uiBootStep(BOOT_TRAPS, trapsCount() ? STEP_OK : STEP_FAIL, trapsCount() ? s : "none found");
  }
  if (haveCredentials) uiBootStep(BOOT_WIFI, STEP_BUSY, ssid);
  else uiBootStep(BOOT_WIFI, STEP_FAIL, "no credentials");
  bootReadyAt = millis() + 45000;  // leave the checklist even if Wi-Fi never comes

  JsonDocument ev(&eventPool);
  stamp(ev);
  ev["event"] = "boot";
  ev["sd"] = sdOk;
  ev["traps"] = trapsCount();
  ev["trap_dir"] = trapsDir();
  if (trapsBundleInfo()[0]) ev["bundle"] = trapsBundleInfo();
  ev["trap_ram"] = (int)trapsMemory();
  installedVersion = readInstalledVersion();
  ev["traps_version"] = installedVersion;
  ev["alert_targets"] = alertsOn ? alertCfg.count : 0;
  if (alertCfg.problem[0]) ev["alerts_problem"] = alertCfg.problem;
  logEvent(ev);

  board.startDecoys();
}

void appInput(UiInput in) {
  if (in == IN_MUTE && uiDisplayOn()) {  // a key that only wakes the screen does nothing else
    muted = !muted;
    uiSetMuted(muted);
  }
  const bool pending = uiUpdatePending();
  uiInput(in);
  if (pending && !uiUpdatePending()) {  // dismissed: do not bring it back after a restart
    news.version = 0;
    saveState();
  }
}

// USB lines starting with "!" are for this chip; anything else goes to the radio.
//   !ls <dir>                 names and sizes
//   !cat <file> [from] [len]  file contents (len up to 4096, default 1024)
//   !put <file>               start writing <file>.part (folders must exist: !mkdir)
//   !data <hex>               append bytes; answers "#OK <total>"
//   !end                      close; answers "#DONE <bytes> <crc32 hex>", then renames
//                             <file>.part to <file> (replacing it)
//   !mkdir <dir>   !rm <file>   !rotate [port]   !update   !reboot   !shot (screenshot)
//   !key left|right|up|down|press|a|b|c|hold-c (press a key)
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
    board.usb->println(upload ? "#OK 0" : "#ERR cannot create file");
  } else if (!strcmp(cmd, "data") && arg) {
    if (!upload) { board.usb->println("#ERR no !put"); return true; }
    uint8_t buf[600];
    int n = 0;
    for (const char *h = arg; h[0] && h[1] && n < (int)sizeof(buf); h += 2) {
      const char pair[3] = {h[0], h[1], 0};
      buf[n++] = (uint8_t)strtol(pair, nullptr, 16);
    }
    if ((int)upload.write(buf, n) != n) { board.usb->println("#ERR write failed"); return true; }
    uploadBytes += n;
    uploadCrc = crc32(uploadCrc, buf, n);
    board.usb->printf("#OK %lu\r\n", (unsigned long)uploadBytes);
  } else if (!strcmp(cmd, "end")) {
    if (!upload) { board.usb->println("#ERR no !put"); return true; }
    upload.close();
    SD.remove(uploadPath);
    const bool renamed = SD.rename(part, uploadPath);
    board.usb->printf("#DONE %lu %08lx%s\r\n", (unsigned long)uploadBytes, (unsigned long)uploadCrc,
                  renamed ? "" : " (rename failed)");
  } else if (!strcmp(cmd, "key") && arg) {  // !key left|right|up|down|press|a|b|c: press a key
    // The Wio's key names (a, b, c, hold-c) and what they do (ack, mute, home, display).
    const char *names[] = {"left", "right", "up", "down", "press", "a", "b", "c", "hold-c",
                           "ack", "mute", "home", "display"};
    const UiInput inputs[] = {IN_LEFT, IN_RIGHT, IN_UP, IN_DOWN, IN_PRESS, IN_ACK, IN_MUTE, IN_HOME, IN_DISPLAY,
                              IN_ACK, IN_MUTE, IN_HOME, IN_DISPLAY};
    for (int i = 0; i < 13; i++)
      if (!strcmp(arg, names[i])) appInput(inputs[i]);
    board.usb->println("#OK");
  } else if (!strcmp(cmd, "shot")) {  // !shot: the screen as hex RGB565 rows, for screenshots
    static uint16_t px[320];
    board.usb->println("#SHOT 320 240");
    for (int y = 0; y < 240; y++) {
      board.tft->readRect(0, y, 320, 1, px);
      board.usb->printf("%03d", y);  // row number: the PC places rows even if one is lost
      for (int x = 0; x < 320; x++) board.usb->printf("%04X", px[x]);
      board.usb->println();
    }
    board.usb->println("#SHOT end");
  } else if (!strcmp(cmd, "reboot")) {  // !reboot: restart both chips (reloads the config)
    board.usb->println("#OK");
    board.usb->flush();
    delay(100);
    board.reboot();
  } else if (!strcmp(cmd, "update")) {  // !update: check for new traps now
    if (!joined) { board.usb->println("#ERR not on Wi-Fi"); return true; }
    if (up.stage != UP_IDLE) { board.usb->println("#ERR already updating"); return true; }
    nextUpdateAt = millis();
    board.usb->println("#OK");
  } else if (!strcmp(cmd, "rotate")) {  // !rotate [port]: change the rotating port now
    if (!joined || !nRotate) { board.usb->println("#ERR not on Wi-Fi"); return true; }
    int next = (rotateIndex + openRotating()) % nRotate;
    for (int i = 0; arg && i < nRotate; i++)
      if (rotatePorts[i] == atoi(arg)) next = i;
    rotateIndex = next;
    saveState();
    lastRotate = millis();
    sendPorts();
    board.usb->printf("#OK %d\r\n", rotatePorts[rotateIndex]);
  } else if (!strcmp(cmd, "rm") && arg) {
    board.usb->println(SD.remove(arg) ? "#OK" : "#ERR remove failed");
  } else if (!strcmp(cmd, "mkdir") && arg) {
    board.usb->println(SD.mkdir(arg) || SD.exists(arg) ? "#OK" : "#ERR mkdir failed");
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
    board.usb->println("#ERR no command or no SD card");
    return;
  }
  if (uploadCommand(arg[0], arg[1])) return;
  if (!arg[1]) {
    board.usb->println("#ERR usage: !ls <dir> | !cat <file> [from] [len] | !put/!data/!end | !mkdir | !rm");
    return;
  }
  File f = SD.open(arg[1], FILE_READ);
  if (!f) {
    board.usb->printf("#ERR cannot open %s\r\n", arg[1]);
    return;
  }
  if (!strcmp(arg[0], "ls") && f.isDirectory()) {
    int count = 0;
    for (File e = f.openNextFile(); e; e = f.openNextFile(), count++) {
      board.usb->printf("#LS %s %s %lu\r\n", e.isDirectory() ? "dir " : "file", e.name(),
                    (unsigned long)(e.isDirectory() ? 0 : e.size()));
      e.close();
    }
    board.usb->printf("#LS end %d entries\r\n", count);
  } else if (!strcmp(arg[0], "cat") && !f.isDirectory()) {
    unsigned long left = arg[3] ? min(atol(arg[3]), 4096L) : 1024;
    if (arg[2]) f.seek(atol(arg[2]));
    board.usb->printf("#CAT %s size %lu\r\n", arg[1], (unsigned long)f.size());
    while (left-- && f.available()) board.usb->write(f.read());
    board.usb->print("\r\n#CAT end\r\n");
  } else {
    board.usb->println("#ERR not a directory / not a file");
  }
  f.close();
}

static void readUsb() {
  static char line[1100];  // "!data " + 512 bytes as hex
  static unsigned n = 0;
  static bool local = false;  // current line starts with "!"
  while (board.usb->available()) {
    const char c = board.usb->read();
    if (n == 0) local = c == '!';
    if (!local) {
      board.link->write(c);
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

void appLoop() {
  readRadio();
  readUsb();
  if (bootReadyAt && (long)(millis() - bootReadyAt) >= 0) {
    bootReadyAt = 0;
    uiBootDone();
  }
  uiLoop();
  if (secondBeepAt && (long)(millis() - secondBeepAt) >= 0) {
    secondBeepAt = 0;
    if (!muted) board.beep(220);
  }
  if (joined && nRotate && rotateMs && millis() - lastRotate >= rotateMs && !held()) {
    lastRotate = millis();
    rotateIndex = (rotateIndex + openRotating()) % nRotate;
    saveState();
    sendPorts();
    JsonDocument ev(&eventPool);
    stamp(ev);
    ev["event"] = "ports";
    ev["ports"] = portText;
    logEvent(ev);
  }
  if (alertsOn && joined && alertCount && !al.busy && up.stage == UP_IDLE &&
      (long)(millis() - al.retryAt) >= 0)
    alertSendNext();
  if (al.busy && millis() - al.last > 60000) {
    char abort[16];
    snprintf(abort, sizeof(abort), "ABORT,%d", al.id);
    sendRow(abort);
    alertFinish("stalled");
  }
  if (joined && up.stage == UP_IDLE && !al.busy && nextUpdateAt && (long)(millis() - nextUpdateAt) >= 0) {
    nextUpdateAt = 0;
    updateStart();
  }
  if (up.stage != UP_IDLE && millis() - up.last > 60000) {
    char abort[16];
    snprintf(abort, sizeof(abort), "ABORT,%d", up.id);
    sendRow(abort);
    updateFinish("failed: stalled", TFT_ORANGE);
  }
  static unsigned long lastSecond = 0, lastSystem = 0;
  if (millis() - lastSecond >= 1000) {
    lastSecond = millis();
    char hhmm[8] = "";
    if (now()) formatTime(hhmm, sizeof(hhmm), "%H:%M", true);
    uiSetClock(hhmm);
    if (joined && nRotate && rotateMs) {
      const long left = (long)(rotateMs - min(millis() - lastRotate, rotateMs)) / 1000;
      uiSetRotation(left, rotateMs / 1000, held());
    }
  }
  if (millis() - lastSystem >= 5000) {
    lastSystem = millis();
    UiSystem sys = {};
    strlcpy(sys.ssid, ssid, sizeof(sys.ssid));
    sys.rssi = rssi;
    sys.uptimeS = millis() / 1000;
    sys.traps = trapsCount();
    sys.trapsVersion = installedVersion;
    strlcpy(sys.lastUpdate, lastUpdate, sizeof(sys.lastUpdate));
    sys.alertTargets = alertsOn ? alertCfg.count : 0;
    sys.alertsSent = alertsSent;
    sys.alertsFailed = alertsFailed;
    sys.radioHeap = radioHeap;
    sys.events = events;
    sys.hits = hitsTotal;
    sys.dropped = dropped;
    uiSetSystem(sys);
  }
}
