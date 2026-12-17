#include "traps.h"

#include <ArduinoJson.h>
#include "storage.h"

namespace {

const int MAX_TRAPS = 700;
const int MAX_ALTS = 1200;
const int MAX_CONDS = 1800;
const int ARENA = 60 * 1024;  // match strings and ids; 500 traps use ~45 KB

enum Where : uint8_t { IN_PATH, IN_HEADERS, IN_BODY, IN_ANY };
const char *METHODS[] = {"", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"};
const int N_METHODS = sizeof(METHODS) / sizeof(METHODS[0]);

struct Cond {
  uint16_t text;  // offset into arena
  uint8_t where;
  uint8_t nocase;
};
struct Alt {
  uint16_t first;  // first condition
  uint8_t count;
  uint8_t method;  // index into METHODS, 0 = any
};
struct Trap {
  uint16_t id;     // offset into arena: with the match text, so it can leave the RAM
  uint16_t first;  // first alternative
  uint8_t count;
  uint8_t severity;
  uint8_t low;     // low confidence
  uint8_t family;
  uint8_t inbox;    // file in <dir>/inbox
  uint32_t offset;  // line in <dir>/bundle.jsonl, or IN_FILE: its own <id>.json
};
const uint32_t IN_FILE = 0xFFFFFFFF;

// On the heap, grown as traps load (by half each time, up to the MAX_ limits): the
// tables take what the traps need (~45 KB for 400) instead of the ~100 KB the limits
// allow, which the ESP32 does not have left once Wi-Fi is up.
Trap *traps;
Alt *alts;
Cond *conds;
char *arena;
int nTraps = 0, nAlts = 0, nConds = 0, used = 0;
int capTraps = 0, capAlts = 0, capConds = 0, capArena = 0;
const char *(*textStore)(const char *text, size_t len) = nullptr;
bool arenaElsewhere = false;  // arena points at the board's copy, not the heap

template <typename T>
bool ensure(T *&table, int &cap, int need, int max) {
  if (need <= cap) return true;
  if (need > max) return false;
  int n = cap ? cap + cap / 2 : 64;
  if (n < need) n = need;
  if (n > max) n = max;
  T *grown = (T *)realloc(table, (size_t)n * sizeof(T));
  if (!grown) return false;
  table = grown;
  cap = n;
  return true;
}

// /cves is where the user keeps them; the others are earlier layouts. In a folder,
// bundle.jsonl (all traps, one per line, made by tools/gen_traps.py) loads in one
// pass; without it every <id>.json is opened, which takes about a minute on FAT.
// Files dropped into <dir>/inbox load either way (a bundled id wins).
const char *DIRS[] = {"/cves", "/cves/traps", "/traps"};
const char *dirName = "";
char bundleInfo[64] = "";  // how the last bundle read went, for the boot event

Severity parseSeverity(const char *s) {
  if (!s) return SEV_UNKNOWN;
  if (!strcmp(s, "critical")) return SEV_CRITICAL;
  if (!strcmp(s, "high")) return SEV_HIGH;
  if (!strcmp(s, "medium")) return SEV_MEDIUM;
  if (!strcmp(s, "low")) return SEV_LOW;
  if (!strcmp(s, "info")) return SEV_INFO;
  return SEV_UNKNOWN;
}

uint8_t parseMethod(const char *m) {
  if (!m) return 0;
  for (int i = 1; i < N_METHODS; i++)
    if (!strcmp(m, METHODS[i])) return i;
  return 0;
}

uint8_t parseWhere(const char *w) {
  if (w && !strcmp(w, "headers")) return IN_HEADERS;
  if (w && !strcmp(w, "body")) return IN_BODY;
  if (w && !strcmp(w, "any")) return IN_ANY;
  return IN_PATH;
}

int store(const char *text) {
  const int n = strlen(text) + 1;
  if (!ensure(arena, capArena, used + n < 4096 ? 4096 : used + n, ARENA)) return -1;
  memcpy(arena + used, text, n);
  used += n;
  return used - n;
}

bool known(const char *id) {
  for (int i = 0; i < nTraps; i++)
    if (!strcmp(arena + traps[i].id, id)) return true;
  return false;
}

// Adds one trap; on any shortage the trap is skipped whole.
bool add(JsonDocument &doc, uint32_t offset, bool inbox) {
  const char *id = doc["id"];
  JsonArray match = doc["match"];
  if (!id || match.isNull() || (inbox && known(id))) return false;
  if (!ensure(traps, capTraps, nTraps + 1, MAX_TRAPS)) return false;
  const int altsBefore = nAlts, condsBefore = nConds, usedBefore = used;
  Trap &t = traps[nTraps];
  char name[20];
  strlcpy(name, id, sizeof(name));
  const int at = store(name);
  if (at < 0) return false;
  t.id = at;
  t.first = nAlts;
  t.severity = parseSeverity(doc["severity"]);
  t.low = doc["confidence"] == "low";
  t.family = doc["family"] | false;
  t.inbox = inbox;
  t.offset = offset;
  for (JsonObject a : match) {
    JsonArray all = a["all"];
    if (all.isNull() || !ensure(alts, capAlts, nAlts + 1, MAX_ALTS)) goto undo;
    Alt &alt = alts[nAlts];
    alt.first = nConds;
    alt.method = parseMethod(a["method"]);
    for (JsonObject c : all) {
      const char *text = c["contains"];
      if (!text || !*text || !ensure(conds, capConds, nConds + 1, MAX_CONDS)) goto undo;
      const int at = store(text);
      if (at < 0) goto undo;
      conds[nConds++] = {(uint16_t)at, parseWhere(c["in"]), (uint8_t)(c["nocase"] | false)};
    }
    alt.count = nConds - alt.first;
    nAlts++;
  }
  t.count = nAlts - t.first;
  if (!t.count) goto undo;
  nTraps++;
  return true;
undo:
  nAlts = altsBefore;
  nConds = condsBefore;
  used = usedBefore;
  return false;
}

bool condHolds(const Cond &c, const Request &r) {
  const char *text = arena + c.text;
  switch (c.where) {
    case IN_PATH: return contains(r.path, r.pathLen, text, c.nocase);
    case IN_HEADERS: return contains(r.headers, r.headersLen, text, c.nocase);
    case IN_BODY: return contains(r.body, r.bodyLen, text, c.nocase);
    default: return contains(r.all, r.allLen, text, c.nocase);
  }
}

bool trapHolds(const Trap &t, const Request &r) {
  for (int a = t.first; a < t.first + t.count; a++) {
    const Alt &alt = alts[a];
    if (alt.method) {
      const char *m = METHODS[alt.method];
      if ((int)strlen(m) != r.methodLen || strncmp(m, r.method, r.methodLen)) continue;
    }
    bool all = true;
    for (int c = alt.first; c < alt.first + alt.count && all; c++) all = condHolds(conds[c], r);
    if (all) return true;
  }
  return false;
}

bool openTrap(int i, File &f) {
  char path[48];
  if (traps[i].offset != IN_FILE) {
    snprintf(path, sizeof(path), "%s/bundle.jsonl", dirName);
    f = SD.open(path, FILE_READ);
    // Seeed's File::seek returns FatFs's result code, 0 on success: check where we are
    // instead of trusting it.
    if (f) {
      f.seek(traps[i].offset);
      if (f.position() != traps[i].offset) f.close();
    }
  } else {
    snprintf(path, sizeof(path), "%s%s/%s.json", dirName, traps[i].inbox ? "/inbox" : "",
             trapId(i));
    f = SD.open(path, FILE_READ);
  }
  return (bool)f;
}

void matchFilter(JsonDocument &filter) {
  filter["id"] = filter["severity"] = filter["confidence"] = filter["family"] = true;
  JsonObject fa = filter["match"].add<JsonObject>();
  fa["method"] = true;
  JsonObject fc = fa["all"].add<JsonObject>();
  fc["in"] = fc["contains"] = fc["nocase"] = true;
}

// Returns the number of traps read; 0 also when there is no bundle.
int loadBundle(const char *path, void (*progress)(int loaded)) {
  File f = SD.open(path, FILE_READ);
  if (!f) return 0;
  const int before = nTraps;
  int damaged = 0;
  char firstError[24] = "";
  const uint32_t size = f.size();
  JsonDocument filter;
  matchFilter(filter);
  for (;;) {
    const uint32_t at = f.position();
    JsonDocument doc;
    const DeserializationError err = deserializeJson(doc, f, DeserializationOption::Filter(filter));
    if (err == DeserializationError::EmptyInput) break;
    if (err) {  // a damaged line: skip to the next one
      if (!damaged++) strlcpy(firstError, err.c_str(), sizeof(firstError));
      int c;
      while ((c = f.read()) >= 0 && c != '\n') {}
      if (c < 0) break;
      continue;
    }
    add(doc, at, false);
    if (progress && nTraps % 50 == 0) progress(nTraps);
  }
  f.close();
  snprintf(bundleInfo, sizeof(bundleInfo), "%s: %d bytes, %d traps, %d bad%s%s", path, (int)size,
           nTraps - before, damaged, damaged ? ", first: " : "", firstError);
  return nTraps - before;
}

void loadFiles(const char *path, bool inbox, void (*progress)(int loaded)) {
  File dir = SD.open(path);
  if (!dir) return;
  JsonDocument filter;
  matchFilter(filter);
  for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
    const char *name = strrchr(f.name(), '/');
    name = name ? name + 1 : f.name();
    const int n = strlen(name);
    if (!f.isDirectory() && n > 5 && !strcmp(name + n - 5, ".json") && strcmp(name, "manifest.json") &&
        strcmp(name, "update.json")) {
      JsonDocument doc;
      if (!deserializeJson(doc, f, DeserializationOption::Filter(filter))) add(doc, IN_FILE, inbox);
      if (progress && nTraps % 25 == 0) progress(nTraps);
    }
    f.close();
  }
  dir.close();
}

}  // namespace

bool contains(const char *hay, int len, const char *needle, bool nocase) {
  const int n = strlen(needle);
  for (int i = 0; i + n <= len; i++) {
    int j = 0;
    if (nocase)
      while (j < n && tolower((uint8_t)hay[i + j]) == tolower((uint8_t)needle[j])) j++;
    else
      while (j < n && hay[i + j] == needle[j]) j++;
    if (j == n) return true;
  }
  return false;
}

void parseRequest(const char *buf, int len, Request &r) {
  r = {"", 0, "", 0, "", 0, buf, len, buf, len};
  int sp1 = -1, sp2 = -1, eol = -1;
  for (int i = 0; i < len && i < 2048; i++) {
    if (buf[i] == ' ' && sp1 < 0) sp1 = i;
    else if (buf[i] == ' ' && sp2 < 0) sp2 = i;
    if (buf[i] == '\n') { eol = i; break; }
  }
  // An HTTP request line: METHOD SP target SP HTTP/x
  if (sp1 <= 0 || sp2 <= sp1 || eol < sp2 || strncmp(buf + sp2 + 1, "HTTP/", 5)) return;
  r.method = buf;
  r.methodLen = sp1;
  r.path = buf + sp1 + 1;
  r.pathLen = sp2 - sp1 - 1;
  r.headers = buf + eol + 1;
  int end = len;
  for (int i = eol + 1; i + 3 < len; i++)
    if (!memcmp(buf + i, "\r\n\r\n", 4)) { end = i + 4; break; }
  r.headersLen = end - (eol + 1);
  r.body = buf + end;
  r.bodyLen = len - end;
}

// Sizes the tables for a bundle of this many bytes in one go, so they rarely have to
// grow: growing needs the old and the new block at once, which a fragmented heap may
// not have. Per KB of the 2026 bundle: 2.2 traps, 3.3 alternatives, 4.6 conditions,
// 190 bytes of match text and ids; 10% more for slack.
void reserve(size_t bundleBytes) {
  const long kb = (long)(bundleBytes / 1024) + 1;
  auto atMost = [](long n, int max) { return (int)(n < max ? n : max); };
  ensure(traps, capTraps, atMost(kb * 24 / 10, MAX_TRAPS), MAX_TRAPS);
  ensure(alts, capAlts, atMost(kb * 36 / 10, MAX_ALTS), MAX_ALTS);
  ensure(conds, capConds, atMost(kb * 51 / 10, MAX_CONDS), MAX_CONDS);
  ensure(arena, capArena, atMost((long)bundleBytes * 21 / 100, ARENA), ARENA);
}

// After a load: let the board keep the match text outside the heap.
void moveText() {
  if (!textStore || !used) return;
  const char *copy = textStore(arena, used);
  if (!copy) return;
  free(arena);
  arena = (char *)copy;  // only read from here on: store() is not called until the next load
  capArena = 0;
  arenaElsewhere = true;
}

void trapsSetTextStore(const char *(*keep)(const char *text, size_t len)) { textStore = keep; }

int trapsLoad(void (*progress)(int loaded)) {
  char path[48];
  if (arenaElsewhere) {  // build the new text in RAM again; the board's copy is replaced after
    arena = nullptr;
    capArena = 0;
    arenaElsewhere = false;
  }
  for (const char *d : DIRS) {
    nTraps = nAlts = nConds = used = 0;
    dirName = d;
    snprintf(path, sizeof(path), "%s/bundle.jsonl", d);
    File f = SD.open(path, FILE_READ);
    if (f) {
      reserve(f.size());
      f.close();
    }
    // An unreadable bundle falls back to the files, slow but complete.
    if (!loadBundle(path, progress)) loadFiles(d, false, progress);
    snprintf(path, sizeof(path), "%s/inbox", d);
    loadFiles(path, true, progress);
    if (nTraps) {
      moveText();
      return nTraps;
    }
  }
  dirName = "";
  return 0;
}

const char *trapsDir() { return dirName; }
const char *trapsBundleInfo() { return bundleInfo; }

int trapsCount() { return nTraps; }

size_t trapsMemory() {
  return nTraps * sizeof(Trap) + nAlts * sizeof(Alt) + nConds * sizeof(Cond) + (arenaElsewhere ? 0 : used);
}

int trapsMatch(const Request &r, int *hits, int maxHits) {
  int n = 0;
  for (int pass = 0; pass < 2; pass++)  // specific CVEs first, then families
    for (int i = 0; i < nTraps && n < maxHits; i++)
      if (traps[i].family == pass && trapHolds(traps[i], r)) hits[n++] = i;
  return n;
}

const char *trapId(int i) { return arena + traps[i].id; }
Severity trapSeverity(int i) { return (Severity)traps[i].severity; }
bool trapLowConfidence(int i) { return traps[i].low; }

const char *severityName(Severity s) {
  static const char *names[] = {"unknown", "info", "low", "medium", "high", "critical"};
  return names[s];
}

bool trapResponse(int i, int &status, char *body, size_t bodySize) {
  File f;
  if (!openTrap(i, f)) return false;
  JsonDocument filter;
  filter["response"] = true;
  JsonDocument doc;
  const bool ok = !deserializeJson(doc, f, DeserializationOption::Filter(filter));
  f.close();
  if (!ok || doc["response"].isNull()) return false;
  status = doc["response"]["status"] | 200;
  strlcpy(body, doc["response"]["body"] | "", bodySize);
  return true;
}

bool trapTitle(int i, char *title, size_t size) {
  File f;
  if (!openTrap(i, f)) return false;
  JsonDocument filter;
  filter["title"] = true;
  JsonDocument doc;
  const bool ok = !deserializeJson(doc, f, DeserializationOption::Filter(filter));
  f.close();
  if (!ok) return false;
  strlcpy(title, doc["title"] | "", size);
  return true;
}
