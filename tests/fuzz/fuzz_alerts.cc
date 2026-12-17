// alerts.json from the card, and attacker data inside alerts: every format must build
// without memory errors, and no attacker byte may start a new HTTP header line.
#include "alerts.h"
#include "common.h"

static const char *ALLOWED[] = {"Content-Type: ", "Title: ", "Priority: ", "Tags: ", "Authorization: "};

static void checkHeaders(const char *h) {
  for (const char *line = h; *line;) {
    bool ok = false;
    for (const char *a : ALLOWED) ok |= !strncmp(line, a, strlen(a));
    if (!ok) abort();  // a header line we did not write
    const char *end = strstr(line, "\r\n");
    if (!end) abort();
    for (const char *p = line; p < end; p++)
      if (*p == '\r' || *p == '\n') abort();
    line = end + 2;
  }
}

// Copies the next piece of input into a field (attacker-controlled event data).
static void take(const uint8_t *&d, size_t &n, char *out, size_t size) {
  size_t k = n ? d[0] % size : 0;
  if (k > n - (n ? 1 : 0)) k = n ? n - 1 : 0;
  if (n) {
    d++;
    n--;
  }
  memcpy(out, d, k);
  out[k] = 0;
  d += k;
  n -= k;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  AlertConfig c;
  parseAlertConfig((const char *)data, size, c);

  static const char *cfg =
      "{\"name\":\"n\",\"alerts\":[{\"format\":\"ntfy\",\"url\":\"https://h/t\",\"token\":\"k\"},"
      "{\"format\":\"telegram\",\"bot_token\":\"1:A\",\"chat_id\":\"2\"},"
      "{\"format\":\"opencanary\",\"url\":\"http://h/\"},{\"format\":\"json\",\"url\":\"http://h/\"}]}";
  parseAlertConfig(cfg, strlen(cfg), c);
  AlertEvent e = {};
  const uint8_t *d = data;
  size_t n = size;
  take(d, n, e.trap, sizeof(e.trap));
  take(d, n, e.title, sizeof(e.title));
  take(d, n, e.method, sizeof(e.method));
  take(d, n, e.path, sizeof(e.path));
  take(d, n, e.userAgent, sizeof(e.userAgent));
  take(d, n, e.host, sizeof(e.host));
  take(d, n, e.service, sizeof(e.service));
  e.severity = size ? data[0] % 6 : 0;
  e.repeats = size;
  e.notice = size > 1 && (data[1] & 1);
  extractLogin("telnet", (const char *)data, size, e.user, sizeof(e.user), e.pass, sizeof(e.pass));
  extractLogin("ftp", (const char *)data, size, e.user, sizeof(e.user), e.pass, sizeof(e.pass));
  for (int i = 0; i < c.count; i++) {
    AlertRequest r;
    if (buildAlert(c.targets[i], c.name, e, r)) checkHeaders(r.headers);
  }
  return 0;
}
