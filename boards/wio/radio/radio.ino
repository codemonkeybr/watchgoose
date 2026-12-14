// RTL8720DN side of the honeypot: joins Wi-Fi, listens on the decoy ports, and talks
// to each client. It does not judge anything: every request goes to the SAMD51 (main),
// which matches it against the traps, logs it and, for HTTP, writes the reply.
//
// Rows (both directions):  $TYPE,field,...*XX   XX = XOR of the bytes between $ and *
//   radio -> main  $READY                         waiting for credentials (every 2 s)
//                  $WIFI,connecting|failed|lost
//                  $IP,a.b.c.d,heap,rssi          joined (repeated every 30 s); free heap, dBm
//                  $TIME,epoch                    from NTP (hourly)
//                  $LISTEN,port,ok|fail           after every $PORTS
//                  $REQ,id,port,ip,wait,hex       what a client sent; wait=1: main must
//                                                 answer with $SEND/$CLOSE for this id
//                  $BUSY,port,ip                  no free client slot: dropped
//                  $ERR,text                      diagnostics (e.g. NTP)
//                  $HEAD,id,status,length         download: response status, Content-Length
//                                                 (-1 if none)
//                  $DATA,id,hex                   download: up to 256 body bytes; send
//                                                 the next chunk only after $ACK
//                  $DONE,id,bytes[,hex]           download complete; after an error
//                                                 status to a POST, hex = the start of
//                                                 the response (the server's reason)
//                  $FAIL,id,reason                download failed
//   main -> radio  $W,hex(ssid),hex(password)     credentials
//                  $PORTS,p,p,...                 ports to listen on (at most 4)
//                  $SEND,id,hex                   bytes for a waiting client
//                  $CLOSE,id                      finish a waiting client
//                  $GET,id,tls,port,host,path     download a file (tls: 1 = HTTPS); one
//                                                 transfer at a time. The certificate is
//                                                 not checked: what is downloaded is signed
//                  $POST,id,tls,port,host,path,hex(headers),hex(body)
//                                                 send an alert; HTTPS checks the server
//                                                 against ca_roots.h. Answers $HEAD then
//                                                 $DONE (the response body is discarded)
//                  $ACK,id                        ready for the next $DATA chunk
//                  $ABORT,id                      stop a download
//
// The network stack allows 8 sockets: 4 listeners leave room for 3 clients and NTP.
// Realtek's printf rejects %lu and %u: format everything with %d.
#include <WiFi.h>

#include <WiFiSSLClient.h>
#include <new>

#include "ca_roots.h"
#include "net.h"
#include "radio.h"

static_assert(SERIAL_BUFFER_SIZE >= 4096, "build with boards/wio/flash.sh (bigger serial buffer)");

static const int MAX_PORTS = 4;
static const int MAX_CLIENTS = 3;
static const unsigned long QUIET_MS = 1500;  // client silent this long: done
static const unsigned long LIFE_MS = 10000;  // hard limit per client
static const unsigned long ANSWER_MS = 3000; // main must answer a $REQ within this

// ---- services ------------------------------------------------------------


// MySQL 5.7 server greeting (protocol 10), with the 4-byte packet header.
static const uint8_t MYSQL_GREETING[] = {
    0x4a, 0x00, 0x00, 0x00, 0x0a, '5', '.', '7', '.', '4', '2', 0x00, 0x2c, 0x00, 0x00, 0x00,
    'k', '7', '#', 'Q', 'p', '2', 'x', '9', 0x00, 0xff, 0xf7, 0x21, 0x02, 0x00, 0xff, 0x81,
    0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 'R', '4', 'v', 'y',
    'Z', '8', 'w', 'L', 'm', '1', 'c', 'D', 0x00, 'm', 'y', 's', 'q', 'l', '_', 'n', 'a',
    't', 'i', 'v', 'e', '_', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd', 0x00};


static const Service SERVICES[] = {
    {80, HTTP, {}, nullptr, 0},
    {8080, HTTP, {}, nullptr, 0},
    // IoT botnet favourites, all HTTP: TR-069/TR-064 (7547), Huawei HG532 UPnP
    // (37215), Realtek SDK UPnP (52869).
    {7547, HTTP, {}, nullptr, 0},
    {37215, HTTP, {}, nullptr, 0},
    {52869, HTTP, {}, nullptr, 0},
    {23, DIALOG,
     {"\xff\xfb\x01\xff\xfb\x03\r\nDebian GNU/Linux 11\r\n\r\nnas login: ", "Password: ",
      "\r\nLogin incorrect\r\n"},
     nullptr, 0},
    {21, DIALOG,
     {"220 ProFTPD Server (Debian) ready.\r\n", "331 Password required.\r\n",
      "530 Login incorrect.\r\n"},
     nullptr, 0},
    {25, DIALOG,
     {"220 nas.lan ESMTP Exim 4.94.2 Debian\r\n", "250 nas.lan Hello\r\n", "250 OK\r\n",
      "550 Relay not permitted\r\n"},
     nullptr, 0},
    {22, CAPTURE_ONLY, {"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3\r\n"}, nullptr, 0},
    {5900, CAPTURE_ONLY, {"RFB 003.008\n"}, nullptr, 0},
    {3306, CAPTURE_ONLY, {}, MYSQL_GREETING, sizeof(MYSQL_GREETING)},
    // Conn speaks first: SMB negotiate, RDP connection request, TLS ClientHello.
};

static const Service FALLBACK = {0, CAPTURE_ONLY, {}, nullptr, 0};

static const Service &serviceFor(int port) {
  for (const Service &s : SERVICES)
    if (s.port == port) return s;
  return FALLBACK;
}

// ---- rows ----------------------------------------------------------------

struct Row {
  uint8_t sum = 0;
  Row(const char *type) {
    Serial.print("\r\n$");
    put(type);
  }
  void put(const char *text) {
    for (const char *p = text; *p; p++) sum ^= *p;
    Serial.print(text);
  }
  void field(const char *text) {
    put(",");
    put(text);
  }
  void field(int n) {
    char text[12];
    snprintf(text, sizeof(text), "%d", n);
    field(text);
  }
  void ip(const uint8_t a[4]) {
    char text[16];
    snprintf(text, sizeof(text), "%d.%d.%d.%d", a[0], a[1], a[2], a[3]);
    field(text);
  }
  void hex(const uint8_t *buf, int len) {
    put(",");
    char pair[3];
    for (int i = 0; i < len; i++) {
      snprintf(pair, sizeof(pair), "%02X", buf[i]);
      put(pair);
    }
  }
  ~Row() {
    char tail[8];
    snprintf(tail, sizeof(tail), "*%02X\r\n", sum);
    Serial.print(tail);
  }
};

static int unhex(const char *hex, uint8_t *out, int max) {
  int n = 0;
  while (hex[0] && hex[1] && n < max) {
    char pair[3] = {hex[0], hex[1], 0};
    out[n++] = (uint8_t)strtol(pair, nullptr, 16);
    hex += 2;
  }
  return n;
}

// ---- state ---------------------------------------------------------------


static int ports[MAX_PORTS];
static int listeners[MAX_PORTS];
static Conn clients[MAX_CLIENTS];
static int nextId = 1;
static bool joined = false;
static char ssid[33], password[65];
static uint8_t ntpServer[4];

static void sendText(Conn &c, const char *text) {
  net_send(c.sock, (const uint8_t *)text, strlen(text));
}

static void finish(Conn &c, bool report) {
  if (report) {
    Row r("REQ");
    r.field(c.id);
    r.field(c.port);
    r.ip(c.ip);
    r.field(0);
    r.hex(c.buf, c.len);
  }
  net_close(c.sock);
  c.sock = -1;
}

// ---- listeners -----------------------------------------------------------

static void reportListen(int i) {
  Row r("LISTEN");
  r.field(ports[i]);
  r.field(listeners[i] >= 0 ? "ok" : "fail");
}

// Only ports that leave the list are closed: a port that just had connections may
// refuse to reopen for a while (TIME_WAIT), so the fixed ones are never touched.
static void setPorts(const int *wanted, int n) {
  if (n > MAX_PORTS) n = MAX_PORTS;
  for (int i = 0; i < MAX_PORTS; i++) {
    bool keep = false;
    for (int j = 0; j < n; j++) keep |= ports[i] == wanted[j];
    if (keep) continue;
    if (listeners[i] >= 0) net_close(listeners[i]);
    listeners[i] = -1;
    ports[i] = 0;
  }
  for (int j = 0; j < n; j++) {
    int slot = -1, free = -1;
    for (int i = 0; i < MAX_PORTS; i++) {
      if (ports[i] == wanted[j]) slot = i;
      if (!ports[i] && free < 0) free = i;
    }
    if (slot < 0) {
      slot = free;
      ports[slot] = wanted[j];
    }
    if (listeners[slot] < 0) listeners[slot] = net_listen(ports[slot]);
    reportListen(slot);
  }
}

// A port that failed to open (still in TIME_WAIT, say) is retried until it opens.
static void retryListeners() {
  static unsigned long last = 0;
  if (millis() - last < 5000) return;
  last = millis();
  for (int i = 0; i < MAX_PORTS; i++) {
    if (!ports[i] || listeners[i] >= 0) continue;
    listeners[i] = net_listen(ports[i]);
    if (listeners[i] >= 0) reportListen(i);
  }
}

static void acceptClient(int index) {
  uint8_t ip[4];
  const int sock = net_accept(listeners[index], ip);
  if (sock < 0) return;
  Conn *c = nullptr;
  for (Conn &slot : clients)
    if (slot.sock < 0) c = &slot;
  if (!c) {
    net_close(sock);
    Row r("BUSY");
    r.field(ports[index]);
    r.ip(ip);
    return;
  }
  c->sock = sock;
  c->port = ports[index];
  c->service = &serviceFor(c->port);
  memcpy(c->ip, ip, 4);
  c->id = nextId++;
  c->len = c->step = c->lineStart = 0;
  c->waiting = false;
  c->opened = c->lastByte = millis();

  if (c->service->binary)
    net_send(sock, c->service->binary, c->service->binaryLen);
  else if (c->service->steps[0])
    sendText(*c, c->service->steps[0]);
  c->step = 1;
}

// ---- clients -------------------------------------------------------------

static bool headComplete(const Conn &c) {
  for (int i = 3; i < c.len; i++)
    if (c.buf[i - 3] == '\r' && c.buf[i - 2] == '\n' && c.buf[i - 1] == '\r' && c.buf[i] == '\n')
      return true;
  return false;
}

// DIALOG: answer each complete line with the next step.
static void advanceDialog(Conn &c) {
  for (int i = c.lineStart; i < c.len; i++) {
    if (c.buf[i] != '\n' && c.buf[i] != '\r') continue;
    const bool empty = i == c.lineStart;
    c.lineStart = i + 1;
    if (empty) continue;  // \r\n pairs and telnet's bare \r
    const char *next = c.step < 4 ? c.service->steps[c.step] : nullptr;
    if (next) sendText(c, next);
    c.step++;
    if (c.step >= 4 || !c.service->steps[c.step]) {
      finish(c, true);
      return;
    }
  }
}

static void readClient(Conn &c) {
  uint8_t chunk[256];
  const int n = net_recv(c.sock, chunk, sizeof(chunk));
  if (n == 0) {  // client closed
    if (!c.waiting) finish(c, true);
    return;
  }
  if (n < 0) return;
  c.lastByte = millis();
  const int room = CAPTURE - c.len;
  const int keep = n < room ? n : room;
  memcpy(c.buf + c.len, chunk, keep);
  c.len += keep;

  if (c.service->kind == DIALOG) {
    advanceDialog(c);
  } else if (c.service->kind == HTTP && !c.waiting && (headComplete(c) || c.len == CAPTURE)) {
    c.waiting = true;
    c.asked = millis();
    Row r("REQ");
    r.field(c.id);
    r.field(c.port);
    r.ip(c.ip);
    r.field(1);
    r.hex(c.buf, c.len);
  } else if (c.len == CAPTURE && c.service->kind == CAPTURE_ONLY) {
    finish(c, true);
  }
}

static void checkTimeouts() {
  const unsigned long now = millis();
  for (Conn &c : clients) {
    if (c.sock < 0) continue;
    if (c.waiting) {
      if (now - c.asked > ANSWER_MS) finish(c, false);  // main already has the request
    } else if (now - c.lastByte > QUIET_MS || now - c.opened > LIFE_MS) {
      finish(c, true);
    }
  }
}

// ---- downloads (trap updates) ------------------------------------------------

static const unsigned long DOWNLOAD_IDLE_MS = 20000;   // no byte or no $ACK this long
static const unsigned long DOWNLOAD_MAX_MS = 300000;

// A fresh TLS client per transfer: Realtek's WiFiSSLClient does not reset cleanly
// between connections (a connection that checks certificates fails after one that
// did not). Its constructor also leaves fields uninitialised (the TLS config pointer
// that the next connect frees, the cached-byte flag), which only works in zeroed
// memory: so it is built in calloc'd memory. It keeps a pointer to the host name
// (SNI), hence downloadHost.
static WiFiSSLClient *tlsConn = nullptr;

static WiFiSSLClient *newTlsClient() {
  void *memory = calloc(1, sizeof(WiFiSSLClient));
  return memory ? new (memory) WiFiSSLClient() : nullptr;
}

static void deleteTlsClient(WiFiSSLClient *c) {
  c->~WiFiSSLClient();
  free(c);
}
static char downloadHost[64];

static struct {
  bool active;
  int id;
  bool tls;
  int sock;            // plain HTTP: our own lwIP socket
  bool discard;        // POST: only the status matters...
  uint8_t why[120];    // ...and, after an error status, the start of the explanation
  int whyLen;
  bool headDone;
  int status;          // from the status line; 0 until it is read
  char line[160];      // header line being read; longer lines are cut (ignored)
  int lineLen;
  uint8_t pending[256];  // body bytes waiting for the next $DATA row
  int pendingLen;
  bool waitAck;
  long length, sent;
  unsigned long started, last;
} dl;

static void downloadEnd(const char *failure) {
  if (failure) {
    Row r("FAIL");
    r.field(dl.id);
    r.field(failure);
  } else {
    Row r("DONE");
    r.field(dl.id);
    r.field((int)dl.sent);
    if (dl.whyLen) r.hex(dl.why, dl.whyLen);
  }
  if (tlsConn) {
    tlsConn->stop();
    deleteTlsClient(tlsConn);
    tlsConn = nullptr;
  } else if (dl.sock >= 0) {
    net_close(dl.sock);
  }
  dl.active = false;
  dl.sock = -1;
}

static void downloadSend(const char *text) {
  if (dl.tls) {
    if (tlsConn) tlsConn->write((const uint8_t *)text, strlen(text));
    return;
  }
  else net_send(dl.sock, (const uint8_t *)text, strlen(text));
}

// >0 bytes read, 0 connection closed, -1 nothing yet.
static int downloadRead(uint8_t *buf, int size) {
  if (dl.tls) {
    if (!tlsConn) return 0;
    if (tlsConn->available()) {
      const int n = tlsConn->read(buf, size);
      if (n > 0) return n;
    }
    return tlsConn->connected() ? -1 : 0;
  }
  return net_recv(dl.sock, buf, size);
}

// GET (headers and body null) or POST. Only POST checks the server's certificate.
static void downloadStart(int id, bool tls, int port, const char *host, const char *path,
                          const char *headers = nullptr, const char *body = nullptr) {
  if (dl.active) {
    Row r("FAIL");
    r.field(id);
    r.field("busy");
    return;
  }
  const bool post = body != nullptr;
  memset(&dl, 0, sizeof(dl));
  dl.active = true;
  dl.id = id;
  dl.tls = tls;
  dl.discard = post;
  dl.sock = -1;
  dl.length = -1;
  dl.started = dl.last = millis();
  strncpy(downloadHost, host, sizeof(downloadHost) - 1);
  downloadHost[sizeof(downloadHost) - 1] = 0;
  // Blocks for the TCP and TLS handshakes (a second or two); decoys wait meanwhile.
  if (tls) {
    // The handshake is bounded by the core patch (boards/wio/patch-realtek-core.sh):
    // 3 s per read, 30 s per write. Alerts carry our data: verify the server.
    tlsConn = newTlsClient();
    if (!tlsConn) return downloadEnd("out of memory");
    const int ok = post ? tlsConn->connect(downloadHost, port, (unsigned char *)CA_ROOTS, nullptr, nullptr)
                        : tlsConn->connect(downloadHost, port);
    if (!ok) return downloadEnd(post ? "connect or certificate" : "connect");
    tlsConn->setRecvTimeout(50);  // then poll: never stall the decoys
  } else {
    IPAddress ip;
    if (WiFi.hostByName(downloadHost, ip) != 1) return downloadEnd("dns");
    const uint8_t a[4] = {ip[0], ip[1], ip[2], ip[3]};
    dl.sock = net_connect(a, port);
    if (dl.sock < 0) return downloadEnd("connect");
  }
  // HTTP/1.0: the server must not use chunked encoding.
  downloadSend(post ? "POST " : "GET ");
  downloadSend(path);
  downloadSend(" HTTP/1.0\r\nHost: ");
  downloadSend(downloadHost);
  downloadSend("\r\nUser-Agent: watchgoose\r\nConnection: close\r\n");
  if (post) {
    char length[40];
    snprintf(length, sizeof(length), "Content-Length: %d\r\n", (int)strlen(body));
    downloadSend(length);
    downloadSend(headers);
    downloadSend("\r\n");
    downloadSend(body);
  } else {
    downloadSend("\r\n");
  }
}

// Reads the status line and headers line by line, keeping only the status and the
// Content-Length, so headers of any size work. Body bytes that came with them go to
// pending.
static bool startsWithNocase(const char *text, const char *prefix) {
  for (; *prefix; text++, prefix++)
    if (tolower((unsigned char)*text) != *prefix) return false;
  return true;
}

static void headLine() {
  dl.line[dl.lineLen] = 0;
  if (!dl.status) {
    const char *space = strchr(dl.line, ' ');
    if (strncmp(dl.line, "HTTP/", 5) || !space) return downloadEnd("not http");
    dl.status = atoi(space + 1);
  } else if (!dl.lineLen) {
    dl.headDone = true;
    {
      Row r("HEAD");
      r.field(dl.id);
      r.field(dl.status);
      r.field((int)dl.length);
    }
    if (dl.discard && dl.status < 300) downloadEnd(nullptr);
  } else if (startsWithNocase(dl.line, "content-length:")) {
    dl.length = atol(dl.line + 15);
  }
  dl.lineLen = 0;
}

static void parseHead(const uint8_t *buf, int n) {
  for (int i = 0; i < n && dl.active; i++) {
    if (dl.headDone && dl.discard) {
      if (dl.whyLen < (int)sizeof(dl.why)) dl.why[dl.whyLen++] = buf[i];
    } else if (dl.headDone) {
      dl.pending[dl.pendingLen++] = buf[i];  // n <= sizeof(pending)
    } else if (buf[i] == '\n') {
      headLine();
    } else if (buf[i] != '\r' && dl.lineLen < (int)sizeof(dl.line) - 1) {
      dl.line[dl.lineLen++] = (char)buf[i];
    }
  }
}

static void downloadPump() {
  if (!dl.active) return;
  const unsigned long now = millis();
  if (now - dl.last > DOWNLOAD_IDLE_MS || now - dl.started > DOWNLOAD_MAX_MS) return downloadEnd("timeout");
  if (dl.waitAck) return;
  if (dl.pendingLen) {  // one chunk per $ACK
    dl.sent += dl.pendingLen;
    Row r("DATA");
    r.field(dl.id);
    r.hex(dl.pending, dl.pendingLen);
    dl.pendingLen = 0;
    dl.waitAck = true;
    return;
  }
  if (dl.headDone && dl.length >= 0 && dl.sent >= dl.length) return downloadEnd(nullptr);
  uint8_t buf[256];
  const int n = downloadRead(buf, sizeof(buf));
  if (n > 0) {
    dl.last = now;
    if (!dl.headDone) {
      parseHead(buf, n);
    } else if (dl.discard) {  // an error response to a POST: keep the start of it
      const int room = (int)sizeof(dl.why) - dl.whyLen;
      const int keep = n < room ? n : room;
      memcpy(dl.why + dl.whyLen, buf, keep);
      dl.whyLen += keep;
      if (dl.whyLen == (int)sizeof(dl.why)) downloadEnd(nullptr);
    } else {
      memcpy(dl.pending, buf, n);
      dl.pendingLen = n;
    }
  } else if (n == 0) {
    if (!dl.headDone) return downloadEnd("no response");
    if (dl.discard) return downloadEnd(nullptr);  // the explanation is best effort
    downloadEnd(dl.length >= 0 && dl.sent != dl.length ? "short" : nullptr);
  } else if (dl.discard && dl.headDone && dl.length >= 0 && dl.whyLen >= dl.length) {
    downloadEnd(nullptr);  // the whole (short) explanation is in
  }
}

// ---- commands from main ----------------------------------------------------

static Conn *byId(int id) {
  for (Conn &c : clients)
    if (c.sock >= 0 && c.id == id) return &c;
  return nullptr;
}

static void join() {
  Row("WIFI").field("connecting");
  for (int attempt = 0; attempt < 3 && !joined; attempt++) {
    const int status = password[0] ? WiFi.begin(ssid, password) : WiFi.begin(ssid);
    joined = status == WL_CONNECTED;
    if (!joined) delay(2000);
  }
  if (!joined) {
    Row("WIFI").field("failed");
    return;
  }
  // Power save lets the radio doze through the router's beacons; the router then
  // drops it ("no beacon for a long time"). A server has to stay awake.
  WiFi.disablePowerSave();
}

// The link dropped: every socket is dead. Main sends $PORTS again after the next $IP.
static void lost() {
  joined = false;
  for (Conn &c : clients)
    if (c.sock >= 0) finish(c, true);
  for (int i = 0; i < MAX_PORTS; i++) {
    if (listeners[i] >= 0) net_close(listeners[i]);
    listeners[i] = -1;
    ports[i] = 0;  // main sends $PORTS again after the rejoin
  }
  Row("WIFI").field("lost");
  if (dl.active) downloadEnd("wifi lost");
}

static void command(char *line) {
  char *star = strchr(line, '*');
  if (line[0] != '$' || !star) return;
  uint8_t sum = 0;
  for (char *p = line + 1; p < star; p++) sum ^= *p;
  if (sum != strtol(star + 1, nullptr, 16)) return;
  *star = 0;
  char *type = line + 1;
  char *rest = strchr(type, ',');
  if (rest) *rest++ = 0;

  if (!strcmp(type, "W") && rest && !ssid[0]) {
    char *comma = strchr(rest, ',');
    if (!comma) return;
    *comma = 0;
    ssid[unhex(rest, (uint8_t *)ssid, sizeof(ssid) - 1)] = 0;
    password[unhex(comma + 1, (uint8_t *)password, sizeof(password) - 1)] = 0;
    if (ssid[0]) join();
  } else if (!strcmp(type, "PORTS") && rest) {
    int wanted[MAX_PORTS], n = 0;
    for (char *tok = strtok(rest, ","); tok && n < MAX_PORTS; tok = strtok(nullptr, ","))
      wanted[n++] = atoi(tok);
    setPorts(wanted, n);
  } else if (!strcmp(type, "SEND") && rest) {
    char *comma = strchr(rest, ',');
    Conn *c = byId(atoi(rest));
    if (!c || !comma) return;
    uint8_t out[700];
    const int n = unhex(comma + 1, out, sizeof(out));
    net_send(c->sock, out, n);
    c->asked = millis();
  } else if (!strcmp(type, "GET") && rest) {
    char *f[5];
    int n = 0;
    for (char *tok = strtok(rest, ","); tok && n < 5; tok = strtok(nullptr, ",")) f[n++] = tok;
    if (n == 5) downloadStart(atoi(f[0]), atoi(f[1]) == 1, atoi(f[2]), f[3], f[4]);
  } else if (!strcmp(type, "POST") && rest) {
    // id,tls,port,host,path,hex(headers),hex(body): split by hand, fields may be empty.
    char *f[7];
    int n = 0;
    for (char *p = rest; p && n < 7;) {
      f[n++] = p;
      p = strchr(p, ',');
      if (p) *p++ = 0;
    }
    if (n < 7) return;
    static char headers[400], body[800];
    headers[unhex(f[5], (uint8_t *)headers, sizeof(headers) - 1)] = 0;
    body[unhex(f[6], (uint8_t *)body, sizeof(body) - 1)] = 0;
    downloadStart(atoi(f[0]), atoi(f[1]) == 1, atoi(f[2]), f[3], f[4], headers, body);
  } else if (!strcmp(type, "ACK") && rest) {
    if (dl.active && dl.id == atoi(rest)) {
      dl.waitAck = false;
      dl.last = millis();
    }
  } else if (!strcmp(type, "ABORT") && rest) {
    if (dl.active && dl.id == atoi(rest)) downloadEnd("aborted");
  } else if (!strcmp(type, "CLOSE") && rest) {
    Conn *c = byId(atoi(rest));
    if (c) finish(*c, false);
  }
}

static void readCommands() {
  static char line[3200];  // a $POST with a full alert is about 2 KB
  static int n = 0;
  while (Serial.available()) {
    const char c = Serial.read();
    if (c != '\n' && c != '\r') {
      if (n < (int)sizeof(line) - 1) line[n++] = c;
      continue;
    }
    line[n] = 0;
    if (n) command(line);
    n = 0;
  }
}

// ---- time and status -------------------------------------------------------

static void reportIp() {
  IPAddress ip = WiFi.localIP();
  const uint8_t a[4] = {ip[0], ip[1], ip[2], ip[3]};
  Row r("IP");
  r.ip(a);
  r.field((int)os_get_free_heap_size_arduino());  // free heap, to spot leaks
  r.field((int)WiFi.RSSI());
}

static bool reportTime() {
  IPAddress server;
  if (!ntpServer[0] && WiFi.hostByName("pool.ntp.org", server) == 1)
    for (int i = 0; i < 4; i++) ntpServer[i] = server[i];
  if (!ntpServer[0]) {
    Row("ERR").field("ntp dns");
    return false;
  }
  const long epoch = net_ntp(ntpServer);
  if (epoch > 0) {
    Row("TIME").field((int)epoch);
    return true;
  }
  ntpServer[0] = 0;  // look the name up again next time
  Row("ERR").field("ntp no answer");
  return false;
}

void setup() {
  Serial.begin(115200);
  delay(500);
  for (int i = 0; i < MAX_PORTS; i++) listeners[i] = -1;
}

void loop() {
  static unsigned long lastReady = 0, lastJoin = 0, lastIp = 0, lastTime = 0, lastCheck = 0;
  static bool haveTime = false;
  readCommands();

  if (!joined) {
    if (!ssid[0]) {
      if (millis() - lastReady > 2000) {
        lastReady = millis();
        Row("READY");
      }
    } else if (!lastJoin || millis() - lastJoin > 10000) {
      join();  // lost the link earlier: rejoin with the credentials we have
      lastJoin = millis();
      lastIp = lastTime = 0;
    }
    delay(10);
    return;
  }
  if (millis() - lastCheck > 3000) {
    lastCheck = millis();
    if (WiFi.status() != WL_CONNECTED) {
      lost();
      lastJoin = millis();
      return;
    }
  }
  if (!lastIp || millis() - lastIp > 30000) {
    lastIp = millis();
    reportIp();
  }
  // Until NTP answers once, retry every minute; then hourly.
  if (!lastTime || millis() - lastTime > (haveTime ? 3600000UL : 60000UL)) {
    lastTime = millis();
    haveTime = reportTime() || haveTime;
  }

  int socks[MAX_PORTS + MAX_CLIENTS];
  uint8_t ready[MAX_PORTS + MAX_CLIENTS];
  for (int i = 0; i < MAX_PORTS; i++) socks[i] = listeners[i];
  for (int i = 0; i < MAX_CLIENTS; i++) socks[MAX_PORTS + i] = clients[i].sock;
  if (net_wait(socks, ready, MAX_PORTS + MAX_CLIENTS, 5) > 0) {
    for (int i = 0; i < MAX_CLIENTS; i++)
      if (ready[MAX_PORTS + i] && clients[i].sock >= 0) readClient(clients[i]);
    for (int i = 0; i < MAX_PORTS; i++)
      if (ready[i]) acceptClient(i);
  }
  checkTimeouts();
  retryListeners();
  downloadPump();
}
