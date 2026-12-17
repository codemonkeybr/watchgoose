// Remote alerts: config from /config/alerts.json, one HTTP request per alert and
// target, and the limits that keep a port scan from flooding a phone. Pure functions:
// they handle attacker data (paths, user agents, passwords) and are fuzzed.
//
// /config/alerts.json (secret: webhook URLs and tokens; never in git):
//   {"name": "living-room",
//    "max_per_hour": 20,
//    "alerts": [
//      {"format": "ntfy", "url": "https://ntfy.sh/my-topic", "token": "tk_...", "min_severity": "any"},
//      {"format": "telegram", "bot_token": "123:ABC...", "chat_id": "456", "min_severity": "high"},
//      {"format": "opencanary", "url": "https://siem.example/ingest", "token": "..."},
//      {"format": "json", "url": "http://10.0.0.5:8080/watchgoose"}]}
// min_severity: any (every connection, trap or not), low, medium, high, critical.
// updates: false to not be told when a new trap bundle is installed (the default is to
// tell every target whatever its min_severity; OpenCanary targets never are).
// token: optional, sent as "Authorization: Bearer <token>" (ntfy, opencanary, json).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "update.h"  // Url

enum AlertFormat : uint8_t { FMT_NTFY, FMT_TELEGRAM, FMT_OPENCANARY, FMT_JSON };

struct AlertTarget {
  AlertFormat format;
  uint8_t minSeverity;  // a Severity value from traps.h; 0 = any connection
  bool updates;         // also send device notices (new traps)
  Url url;
  char token[96];
  char chatId[32];
};

struct AlertConfig {
  char name[32];
  AlertTarget targets[4];
  int count;
  int maxPerHour;
  char problem[96];  // first thing wrong with the file, "" if none; never holds secrets
};

// Reads alerts.json. Targets with a bad format or URL are skipped (problem says
// which and why). False if no target is usable (then alerts are off).
bool parseAlertConfig(const char *json, size_t len, AlertConfig &out);

// One event, flattened for alerts. Strings are already printable (no control bytes).
struct AlertEvent {
  char utc[24];     // "2026-12-14 20:35:01", "" if the time is not known yet
  char local[24];   // same in the configured time zone
  char src[16];     // attacker IP
  char dst[16];     // our IP
  int dstPort;
  char service[16];
  uint8_t severity;  // Severity of the worst trap hit, 0 = no trap
  char trap[24];     // id of the first trap hit, "" if none
  char title[64];
  char method[12];
  char path[128];
  char host[64];     // HTTP Host header
  char userAgent[96];
  char user[48];     // captured login, "" if none
  char pass[48];
  int repeats;       // similar events folded into this one since the last alert
  bool notice;       // not an attack: title is a message from the device (new traps)
};

// The request for one target: path (with any query), extra header lines (each ending
// in \r\n, Content-Type included) and body. False if it does not fit.
struct AlertRequest {
  char path[160];
  char headers[320];
  char body[640];
};
bool buildAlert(const AlertTarget &t, const char *name, const AlertEvent &e, AlertRequest &out);

// Username and password typed into the Telnet or FTP dialog (data = what the client
// sent, as logged). Empty strings when there are none.
void extractLogin(const char *service, const char *data, int len, char *user, size_t userSize,
                  char *pass, size_t passSize);

// Folds repeats of the same source and trap within 10 minutes, and caps alerts per
// hour. admit() says whether to alert now; repeats = events folded since the last one.
struct AlertLimiter {
  struct Entry {
    char src[16];
    char trap[24];
    uint32_t last;
    int folded;
  } entries[16];
  uint32_t windowStart;
  int sentInWindow;
};
void limiterReset(AlertLimiter &l);
bool limiterAdmit(AlertLimiter &l, const char *src, const char *trap, uint32_t nowSec, int maxPerHour,
                  int &repeats);
