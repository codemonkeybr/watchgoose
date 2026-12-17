// Runs core/src/alerts.cpp on the PC: config parsing, the three message formats, login
// extraction, and the limiter. Built and run by tests/run.sh. Exit code = failures.
#include <ArduinoJson.h>
#include <stdio.h>
#include <string.h>

#include <string>

#include "alerts.h"
#include "traps.h"

std::string SD_ROOT;  // the SD stand-in that core/ links against; unused here
SDClass SD;

static int fails = 0;

static void check(const char *name, bool ok) {
  if (!ok) fails++;
  printf("%s %s\n", ok ? "ok  " : "FAIL", name);
}

static AlertEvent sample() {
  AlertEvent e = {};
  strcpy(e.utc, "2026-12-14 20:35:01");
  strcpy(e.local, "2026-12-14 14:35:01");
  strcpy(e.src, "192.168.1.50");
  strcpy(e.dst, "192.168.1.176");
  e.dstPort = 80;
  strcpy(e.service, "http");
  e.severity = SEV_HIGH;
  strcpy(e.trap, "CVE-2021-41773");
  strcpy(e.title, "Apache 2.4.49 - Path Traversal");
  strcpy(e.method, "GET");
  strcpy(e.path, "/cgi-bin/.%2e/.%2e/etc/passwd");
  strcpy(e.host, "nas");
  strcpy(e.userAgent, "curl/8.5");
  return e;
}

int main() {
  AlertConfig c;
  const char *cfg = R"({"name":"lab","max_per_hour":5,"alerts":[
    {"format":"ntfy","url":"https://ntfy.sh/goose-topic","min_severity":"any"},
    {"format":"telegram","bot_token":"123:ABC_def","chat_id":"-100456","min_severity":"high"},
    {"format":"opencanary","url":"http://10.0.0.5:8080/ingest","token":"s3cret"},
    {"format":"carrier-pigeon","url":"https://x/"},
    {"format":"ntfy","url":"https://ntfy.sh/a","token":"bad\r\nX-Injected: 1"}]})";
  check("config parses", parseAlertConfig(cfg, strlen(cfg), c));
  check("unknown format and unsafe token skipped", c.count == 3);
  check("name and rate", !strcmp(c.name, "lab") && c.maxPerHour == 5);
  check("telegram url built from bot token",
        c.targets[1].format == FMT_TELEGRAM && !strcmp(c.targets[1].url.host, "api.telegram.org") &&
            !strcmp(c.targets[1].url.path, "/bot123:ABC_def/sendMessage") && c.targets[1].url.tls);
  check("min severity", c.targets[0].minSeverity == 0 && c.targets[1].minSeverity == SEV_HIGH);
  check("no alerts list = off", !parseAlertConfig("{\"name\":\"x\"}", 12, c) && c.count == 0 &&
                                    strstr(c.problem, "alerts"));
  const char *numeric = R"({"alerts":[{"format":"telegram","bot_token":"1:A","chat_id":123456789}]})";
  check("telegram chat_id as a number", parseAlertConfig(numeric, strlen(numeric), c) && !strcmp(c.targets[0].chatId, "123456789"));
  const char *noChat = R"({"alerts":[{"format":"telegram","bot_token":"1:SECRET"}]})";
  check("problem names the field, not the secret", !parseAlertConfig(noChat, strlen(noChat), c) &&
                                                     strstr(c.problem, "missing chat_id") && !strstr(c.problem, "SECRET"));
  check("bad JSON reported", !parseAlertConfig("{oops", 5, c) && strstr(c.problem, "not valid JSON"));

  parseAlertConfig(cfg, strlen(cfg), c);
  AlertEvent e = sample();
  AlertRequest r;

  check("opencanary builds", buildAlert(c.targets[2], c.name, e, r));
  JsonDocument d;
  deserializeJson(d, r.body);
  check("opencanary fields",
        d["dst_host"] == "192.168.1.176" && d["dst_port"] == 80 && d["src_host"] == "192.168.1.50" &&
            d["logtype"] == 3000 && d["node_id"] == "lab" && d["utc_time"] == "2026-12-14 20:35:01" &&
            d["logdata"]["PATH"] == "/cgi-bin/.%2e/.%2e/etc/passwd" && d["logdata"]["USERAGENT"] == "curl/8.5" &&
            d["logdata"]["REQUEST_TYPE"] == "GET" && d["logdata"]["WATCHGOOSE_TRAP"] == "CVE-2021-41773" &&
            d["logdata"]["WATCHGOOSE_SEVERITY"] == "high");
  check("opencanary bearer token", strstr(r.headers, "Authorization: Bearer s3cret\r\n") != nullptr);

  AlertEvent t = sample();
  strcpy(t.service, "telnet");
  t.method[0] = t.path[0] = 0;
  strcpy(t.user, "root");
  strcpy(t.pass, "admin\"123");
  buildAlert(c.targets[2], c.name, t, r);
  deserializeJson(d, r.body);
  check("opencanary telnet login", d["logtype"] == 6001 && d["logdata"]["USERNAME"] == "root" &&
                                       d["logdata"]["PASSWORD"] == "admin\"123");

  check("telegram builds", buildAlert(c.targets[1], c.name, e, r));
  deserializeJson(d, r.body);
  check("telegram body", d["chat_id"] == "-100456" && strstr(d["text"] | "", "CVE-2021-41773") &&
                             d["parse_mode"].isNull() && !strstr(r.headers, "Authorization"));

  AlertEvent evil = sample();
  strcpy(evil.trap, "X\r\nInjected: yes");
  strcpy(evil.path, "/a\r\nInjected: yes");
  check("ntfy builds", buildAlert(c.targets[0], c.name, evil, r));
  check("ntfy headers cannot be split by attacker data", !strstr(r.headers, "\r\nInjected"));
  check("ntfy priority for high", strstr(r.headers, "Priority: 4\r\n") != nullptr);

  AlertEvent n = {};
  n.notice = true;
  strcpy(n.title, "new traps 2026-12-17: 401 in total (+3)");
  check("update notice on by default", c.targets[0].updates && c.targets[1].updates);
  check("notice to ntfy", buildAlert(c.targets[0], c.name, n, r) && strstr(r.headers, "traps updated") &&
                              strstr(r.headers, "Priority: 3\r\n") && strstr(r.body, "401 in total"));
  check("notice to telegram", buildAlert(c.targets[1], c.name, n, r) && strstr(r.body, "lab: new traps"));
  check("no notice for opencanary", !buildAlert(c.targets[2], c.name, n, r));
  const char *quiet = R"({"alerts":[{"format":"json","url":"http://h/","updates":false}]})";
  AlertConfig q;
  check("updates can be turned off", parseAlertConfig(quiet, strlen(quiet), q) && !q.targets[0].updates);

  char user[48], pass[48];
  const char telnet[] = "\xff\xfd\x01\xff\xfd\x1f" "root\r\0admin123\r\n";
  extractLogin("telnet", telnet, sizeof(telnet) - 1, user, sizeof(user), pass, sizeof(pass));
  check("telnet login", !strcmp(user, "root") && !strcmp(pass, "admin123"));
  const char ftp[] = "USER anonymous\r\nPASS guest@\r\nQUIT\r\n";
  extractLogin("ftp", ftp, sizeof(ftp) - 1, user, sizeof(user), pass, sizeof(pass));
  check("ftp login", !strcmp(user, "anonymous") && !strcmp(pass, "guest@"));
  extractLogin("http", ftp, sizeof(ftp) - 1, user, sizeof(user), pass, sizeof(pass));
  check("no login for http", !user[0] && !pass[0]);

  AlertLimiter l;
  limiterReset(l);
  int rep;
  check("first alert passes", limiterAdmit(l, "1.2.3.4", "T", 1000, 3, rep) && rep == 0);
  check("repeat within 10 min folded", !limiterAdmit(l, "1.2.3.4", "T", 1100, 3, rep));
  check("other trap passes", limiterAdmit(l, "1.2.3.4", "U", 1100, 3, rep));
  check("after 10 min passes, reports folded", limiterAdmit(l, "1.2.3.4", "T", 1700, 3, rep) && rep == 1);
  check("hourly cap", !limiterAdmit(l, "5.6.7.8", "T", 1800, 3, rep));
  check("next hour passes", limiterAdmit(l, "5.6.7.8", "T", 1000 + 3600, 3, rep));

  printf("%d failed\n", fails);
  return fails;
}
