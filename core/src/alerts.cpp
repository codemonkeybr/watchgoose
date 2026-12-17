#include "alerts.h"

#include <ArduinoJson.h>
#include <stdio.h>
#include <string.h>

#include "traps.h"

static const uint32_t FOLD_SECONDS = 600;

static uint8_t severityFrom(const char *s) {
  if (!s || !strcmp(s, "any")) return 0;
  if (!strcmp(s, "low")) return SEV_LOW;
  if (!strcmp(s, "medium")) return SEV_MEDIUM;
  if (!strcmp(s, "high")) return SEV_HIGH;
  if (!strcmp(s, "critical")) return SEV_CRITICAL;
  return 0;
}

static const char *severityText(uint8_t s) {
  return s ? severityName((Severity)s) : "none";
}

// Header values and URL parts must not carry CR, LF or anything that could split a
// request: keep printable ASCII only.
static bool cleanToken(const char *s) {
  for (; *s; s++)
    if ((unsigned char)*s < 33 || (unsigned char)*s > 126 || *s == ',') return false;
  return true;
}

static void headerSafe(char *out, size_t size, const char *in) {
  size_t n = 0;
  for (; *in && n + 1 < size; in++) out[n++] = ((unsigned char)*in >= 32 && (unsigned char)*in < 127) ? *in : '?';
  out[n] = 0;
}

// A number or a string, as text (chat ids are numbers in Telegram's own output).
static void textOf(JsonVariant v, char *out, size_t size) {
  out[0] = 0;
  if (v.is<const char *>()) snprintf(out, size, "%s", v.as<const char *>());
  else if (v.is<long long>()) snprintf(out, size, "%lld", v.as<long long>());
}

static void problem(AlertConfig &c, int index, const char *format, const char *what) {
  if (c.problem[0]) return;
  if (index < 0) snprintf(c.problem, sizeof(c.problem), "%s", what);
  else snprintf(c.problem, sizeof(c.problem), "alert %d (%s): %s", index + 1, format, what);
}

bool parseAlertConfig(const char *json, size_t len, AlertConfig &out) {
  memset(&out, 0, sizeof(out));
  JsonDocument doc;
  const DeserializationError err = deserializeJson(doc, json, len);
  if (err) {
    snprintf(out.problem, sizeof(out.problem), "not valid JSON (%s)", err.c_str());
    return false;
  }
  headerSafe(out.name, sizeof(out.name), doc["name"] | "watchgoose");
  out.maxPerHour = doc["max_per_hour"] | 20;
  if (out.maxPerHour < 1) out.maxPerHour = 1;
  if (out.maxPerHour > 600) out.maxPerHour = 600;
  JsonArray list = doc["alerts"];
  if (list.isNull()) {
    problem(out, -1, "", "no \"alerts\" list");
    return false;
  }
  int index = -1;
  for (JsonObject a : list) {
    index++;
    if (out.count >= 4) {
      problem(out, index, "", "only 4 alerts are used");
      break;
    }
    AlertTarget &t = out.targets[out.count];
    memset(&t, 0, sizeof(t));
    char format[16];
    snprintf(format, sizeof(format), "%s", a["format"] | "?");
    t.minSeverity = severityFrom(a["min_severity"]);
    t.updates = a["updates"] | true;
    const char *token = a["token"] | "";
    if (strlen(token) >= sizeof(t.token) || !cleanToken(token)) {
      problem(out, index, format, "token too long or has spaces/commas");
      continue;
    }
    strcpy(t.token, token);
    if (!strcmp(format, "telegram")) {
      char bot[128], chat[40];
      textOf(a["bot_token"], bot, sizeof(bot));
      textOf(a["chat_id"], chat, sizeof(chat));
      if (!*bot) { problem(out, index, format, "missing bot_token"); continue; }
      if (!*chat) { problem(out, index, format, "missing chat_id"); continue; }
      if (!cleanToken(bot)) { problem(out, index, format, "bot_token has spaces or commas"); continue; }
      if (!cleanToken(chat) || strlen(chat) >= sizeof(t.chatId)) {
        problem(out, index, format, "chat_id is not a plain id");
        continue;
      }
      char url[200];
      if (snprintf(url, sizeof(url), "https://api.telegram.org/bot%s/sendMessage", bot) >= (int)sizeof(url) ||
          !parseUrl(url, t.url)) {
        problem(out, index, format, "bot_token too long");
        continue;
      }
      strcpy(t.chatId, chat);
      t.token[0] = 0;  // Telegram authenticates through the bot token in the path
      t.format = FMT_TELEGRAM;
    } else {
      if (!strcmp(format, "ntfy")) t.format = FMT_NTFY;
      else if (!strcmp(format, "opencanary")) t.format = FMT_OPENCANARY;
      else if (!strcmp(format, "json")) t.format = FMT_JSON;
      else {
        problem(out, index, format, "unknown format (ntfy, telegram, opencanary, json)");
        continue;
      }
      if (!parseUrl(a["url"] | "", t.url)) {
        problem(out, index, format, "url missing or not http(s)://host/path");
        continue;
      }
    }
    out.count++;
  }
  return out.count > 0;
}

// ---- messages -------------------------------------------------------------------

static void appendf(char *out, size_t size, const char *format, const char *value) {
  const size_t n = strlen(out);
  if (n + 1 < size) snprintf(out + n, size - n, format, value);
}

static void summary(const char *name, const AlertEvent &e, char *out, size_t size) {
  out[0] = 0;
  char line[200];
  if (e.notice) {
    snprintf(line, sizeof(line), "%s: %s", name, e.title);
    appendf(out, size, "%s\n", line);
    if (e.local[0]) appendf(out, size, "at %s", e.local);
    return;
  }
  if (e.trap[0])
    snprintf(line, sizeof(line), "%s: %s %s (%s)", name, e.trap, e.title, severityText(e.severity));
  else
    snprintf(line, sizeof(line), "%s: connection to %s", name, e.service);
  appendf(out, size, "%s\n", line);
  snprintf(line, sizeof(line), "from %s to port %d (%s)", e.src, e.dstPort, e.service);
  appendf(out, size, "%s\n", line);
  if (e.method[0]) {
    snprintf(line, sizeof(line), "%s %s", e.method, e.path);
    appendf(out, size, "%s\n", line);
  }
  if (e.user[0] || e.pass[0]) {
    snprintf(line, sizeof(line), "login: %s / %s", e.user, e.pass);
    appendf(out, size, "%s\n", line);
  }
  if (e.repeats) {
    snprintf(line, sizeof(line), "+%d similar since the last alert", e.repeats);
    appendf(out, size, "%s\n", line);
  }
  if (e.local[0]) appendf(out, size, "at %s", e.local);
}

static int openCanaryType(const AlertEvent &e) {
  if (!strcmp(e.service, "telnet")) return 6001;  // LOG_TELNET_LOGIN_ATTEMPT
  if (!strcmp(e.service, "ftp")) return 2000;     // LOG_FTP_LOGIN_ATTEMPT
  if (!strcmp(e.service, "ssh")) return 4001;     // LOG_SSH_REMOTE_VERSION_SENT
  if (!strcmp(e.service, "vnc")) return 12001;    // LOG_VNC
  if (!strcmp(e.service, "rdp")) return 14001;    // LOG_RDP
  if (!strcmp(e.service, "mysql")) return 9003;   // LOG_MYSQL_CONNECTION_MADE
  if (e.method[0]) return 3000;                   // LOG_HTTP_GET (any HTTP request)
  return 18005;                                   // LOG_TCP_BANNER_DATA_RECEIVED
}

static bool serialize(JsonDocument &doc, char *out, size_t size) {
  const size_t n = measureJson(doc);
  if (n + 1 > size) return false;
  serializeJson(doc, out, size);
  return true;
}

bool buildAlert(const AlertTarget &t, const char *name, const AlertEvent &e, AlertRequest &out) {
  memset(&out, 0, sizeof(out));
  strncpy(out.path, t.url.path, sizeof(out.path) - 1);
  char text[600];
  summary(name, e, text, sizeof(text));
  char auth[128] = "";
  if (t.token[0]) snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", t.token);

  if (e.notice && t.format == FMT_OPENCANARY) return false;  // its format is for attacks

  if (t.format == FMT_NTFY) {
    char title[120], safe[120];
    if (e.notice) snprintf(title, sizeof(title), "watchgoose %s: traps updated", name);
    else if (e.trap[0]) snprintf(title, sizeof(title), "watchgoose %s: %s", name, e.trap);
    else snprintf(title, sizeof(title), "watchgoose %s: %s from %s", name, e.service, e.src);
    headerSafe(safe, sizeof(safe), title);
    const int priority = e.severity >= SEV_CRITICAL ? 5 : e.severity >= SEV_HIGH ? 4 : 3;
    const int n = snprintf(out.headers, sizeof(out.headers),
                           "Content-Type: text/plain\r\nTitle: %s\r\nPriority: %d\r\nTags: %s\r\n%s", safe,
                           priority, e.notice ? "package" : e.severity >= SEV_HIGH ? "rotating_light" : "eyes", auth);
    if (n >= (int)sizeof(out.headers)) return false;
    strncpy(out.body, text, sizeof(out.body) - 1);
    return true;
  }

  JsonDocument doc;
  if (t.format == FMT_TELEGRAM) {
    doc["chat_id"] = t.chatId;
    doc["text"] = text;  // plain text: no parse_mode, so attacker data cannot format
    doc["disable_web_page_preview"] = true;
  } else if (t.format == FMT_OPENCANARY) {
    // The event as OpenCanary logs it (opencanary/logger.py), extras in logdata.
    doc["dst_host"] = e.dst;
    doc["dst_port"] = e.dstPort;
    doc["src_host"] = e.src;
    doc["src_port"] = -1;
    doc["logtype"] = openCanaryType(e);
    doc["node_id"] = name;
    doc["utc_time"] = e.utc;
    doc["local_time"] = e.utc;
    doc["local_time_adjusted"] = e.local;
    JsonObject d = doc["logdata"].to<JsonObject>();
    if (e.user[0] || e.pass[0]) {
      d["USERNAME"] = e.user;
      d["PASSWORD"] = e.pass;
    }
    if (e.method[0]) {
      d["REQUEST_TYPE"] = e.method;
      d["PATH"] = e.path;
      if (e.host[0]) d["HOSTNAME"] = e.host;
      if (e.userAgent[0]) d["USERAGENT"] = e.userAgent;
    }
    if (e.trap[0]) {
      d["WATCHGOOSE_TRAP"] = e.trap;
      d["WATCHGOOSE_TITLE"] = e.title;
    }
    d["WATCHGOOSE_SEVERITY"] = severityText(e.severity);
    if (e.repeats) d["WATCHGOOSE_REPEATS"] = e.repeats;
  } else if (e.notice) {  // FMT_JSON
    doc["node"] = name;
    doc["time"] = e.utc;
    doc["event"] = "update";
    doc["message"] = e.title;
  } else {  // FMT_JSON
    doc["node"] = name;
    doc["time"] = e.utc;
    doc["src"] = e.src;
    doc["dst"] = e.dst;
    doc["port"] = e.dstPort;
    doc["service"] = e.service;
    doc["severity"] = severityText(e.severity);
    if (e.trap[0]) {
      doc["trap"] = e.trap;
      doc["title"] = e.title;
    }
    if (e.method[0]) {
      doc["method"] = e.method;
      doc["path"] = e.path;
      if (e.userAgent[0]) doc["user_agent"] = e.userAgent;
    }
    if (e.user[0] || e.pass[0]) {
      doc["username"] = e.user;
      doc["password"] = e.pass;
    }
    if (e.repeats) doc["repeats"] = e.repeats;
  }
  if (!serialize(doc, out.body, sizeof(out.body))) return false;
  const int n = snprintf(out.headers, sizeof(out.headers), "Content-Type: application/json\r\n%s", auth);
  return n < (int)sizeof(out.headers);
}

// ---- logins -----------------------------------------------------------------------

// One line of the client's input, without telnet commands (IAC sequences) or NULs.
static int nextLine(const char *data, int len, int &at, char *out, size_t size) {
  size_t n = 0;
  bool any = false;
  while (at < len) {
    const unsigned char c = data[at++];
    if (c == 0xFF && at + 1 < len) {  // IAC <cmd> <option>
      at += 2;
      continue;
    }
    if (c == '\r' || c == '\n') {
      if (any) break;
      continue;
    }
    if (c == 0) continue;
    any = true;
    if (n + 1 < size) out[n++] = (c >= 32 && c < 127) ? c : '?';
  }
  out[n] = 0;
  return any;
}

void extractLogin(const char *service, const char *data, int len, char *user, size_t userSize,
                  char *pass, size_t passSize) {
  user[0] = pass[0] = 0;
  int at = 0;
  if (!strcmp(service, "telnet")) {  // login: <user>, Password: <pass>
    if (nextLine(data, len, at, user, userSize)) nextLine(data, len, at, pass, passSize);
  } else if (!strcmp(service, "ftp")) {  // USER <user>, PASS <pass>
    char line[96];
    while (nextLine(data, len, at, line, sizeof(line))) {
      if (!strncmp(line, "USER ", 5)) snprintf(user, userSize, "%s", line + 5);
      else if (!strncmp(line, "PASS ", 5)) snprintf(pass, passSize, "%s", line + 5);
    }
  }
}

// ---- limits -----------------------------------------------------------------------

void limiterReset(AlertLimiter &l) { memset(&l, 0, sizeof(l)); }

bool limiterAdmit(AlertLimiter &l, const char *src, const char *trap, uint32_t now, int maxPerHour,
                  int &repeats) {
  repeats = 0;
  AlertLimiter::Entry *e = nullptr, *oldest = &l.entries[0];
  for (AlertLimiter::Entry &x : l.entries) {
    if (x.last && !strncmp(x.src, src, sizeof(x.src)) && !strncmp(x.trap, trap, sizeof(x.trap))) e = &x;
    if (x.last < oldest->last) oldest = &x;
  }
  if (e && now - e->last < FOLD_SECONDS) {  // seen recently: fold it into the next alert
    e->folded++;
    return false;
  }
  if (now - l.windowStart >= 3600 || !l.windowStart) {
    l.windowStart = now ? now : 1;
    l.sentInWindow = 0;
  }
  if (l.sentInWindow >= maxPerHour) {
    if (e) e->folded++;
    return false;
  }
  if (!e) {
    e = oldest;
    memset(e, 0, sizeof(*e));
    strncpy(e->src, src, sizeof(e->src) - 1);
    strncpy(e->trap, trap, sizeof(e->trap) - 1);
  }
  repeats = e->folded;
  e->folded = 0;
  e->last = now ? now : 1;
  l.sentInWindow++;
  return true;
}
