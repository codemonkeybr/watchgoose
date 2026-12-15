// RTL8720DN side of the Wio Terminal: runs the decoy servers (decoys/) and talks to
// the SAMD51 (main/) over its UART. This file only supplies Realtek's Wi-Fi and TLS.
// Realtek's printf rejects %lu and %u: format everything with %d.
#include <WiFi.h>

#include <WiFiSSLClient.h>
#include <new>

#include "ca_roots.h"
#include "decoys.h"

static_assert(SERIAL_BUFFER_SIZE >= 4096, "build with boards/wio/build.sh (bigger serial buffer)");

static bool wifiJoin(const char *ssid, const char *password) {
  const int status = password[0] ? WiFi.begin((char *)ssid, (char *)password) : WiFi.begin((char *)ssid);
  if (status != WL_CONNECTED) return false;
  // Power save lets the radio doze through the router's beacons; the router then
  // drops it ("no beacon for a long time"). A server has to stay awake.
  WiFi.disablePowerSave();
  return true;
}

static bool wifiUp() { return WiFi.status() == WL_CONNECTED; }

static void localIp(uint8_t a[4]) {
  IPAddress ip = WiFi.localIP();
  for (int i = 0; i < 4; i++) a[i] = ip[i];
}

static int rssi() { return (int)WiFi.RSSI(); }

static long freeHeap() { return (long)os_get_free_heap_size_arduino(); }

static bool resolve(const char *host, uint8_t a[4]) {
  IPAddress ip;
  if (WiFi.hostByName(host, ip) != 1) return false;
  for (int i = 0; i < 4; i++) a[i] = ip[i];
  return true;
}

// A fresh TLS client per transfer: Realtek's WiFiSSLClient does not reset cleanly
// between connections (a connection that checks certificates fails after one that
// did not). Its constructor also leaves fields uninitialised (the TLS config pointer
// that the next connect frees, the cached-byte flag), which only works in zeroed
// memory: so it is built in calloc'd memory. It keeps the host pointer (SNI): the
// decoys keep that string alive for the whole transfer.
static void tlsClose(void *conn) {
  WiFiSSLClient *c = (WiFiSSLClient *)conn;
  c->stop();
  c->~WiFiSSLClient();
  free(c);
}

static void *tlsOpen(const char *host, int port, bool verify) {
  void *memory = calloc(1, sizeof(WiFiSSLClient));
  if (!memory) return nullptr;
  WiFiSSLClient *c = new (memory) WiFiSSLClient();
  // The handshake is bounded by the core patch (boards/wio/patch-realtek-core.sh):
  // 3 s per read, 30 s per write.
  const int ok = verify ? c->connect((char *)host, port, (unsigned char *)CA_ROOTS, nullptr, nullptr)
                        : c->connect((char *)host, port);
  if (!ok) {
    tlsClose(c);
    return nullptr;
  }
  c->setRecvTimeout(50);  // then poll: never stall the decoys
  return c;
}

static int tlsWrite(void *conn, const uint8_t *buf, int len) {
  return ((WiFiSSLClient *)conn)->write(buf, len);
}

static int tlsRead(void *conn, uint8_t *buf, int size) {
  WiFiSSLClient *c = (WiFiSSLClient *)conn;
  if (c->available()) {
    const int n = c->read(buf, size);
    if (n > 0) return n;
  }
  return c->connected() ? -1 : 0;
}

void setup() {
  Serial.begin(115200);
  delay(500);
  DecoyBoard board = {&Serial, wifiJoin, wifiUp, localIp, rssi, freeHeap, resolve,
                      tlsOpen, tlsWrite, tlsRead, tlsClose};
  decoysBegin(board);
}

void loop() { decoysLoop(); }
