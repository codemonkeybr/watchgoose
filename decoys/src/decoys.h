// The decoy servers: join Wi-Fi, listen on the decoy ports, talk to each client, and
// fetch or post over HTTP(S) for the app. They judge nothing: every request goes to
// the app (app/) as a row, and the app decides and answers.
//
// The Wio runs this on its RTL8720DN and the rows cross a UART; a single-chip board
// (the CYD) runs it next to the app and the rows go through memory. The row protocol
// is described at the top of decoys.cpp.
#pragma once
#include <Arduino.h>

// What the board provides.
struct DecoyBoard {
  Stream *link;  // rows to and from the app

  // One attempt to join; may block for a few seconds. Also turns power save off: a
  // dozing radio misses beacons and the router drops it.
  bool (*wifiJoin)(const char *ssid, const char *password);
  bool (*wifiUp)();
  void (*localIp)(uint8_t ip[4]);
  int (*rssi)();         // dBm
  long (*freeHeap)();    // bytes
  bool (*resolve)(const char *host, uint8_t ip[4]);

  // A TLS connection for one transfer (nullptr: failed). verify: check the server
  // against CA_ROOTS (alerts carry our data); downloads are signed, so they don't.
  // Reads must not block: >0 bytes, 0 closed, -1 nothing yet.
  void *(*tlsOpen)(const char *host, int port, bool verify);
  int (*tlsWrite)(void *conn, const uint8_t *buf, int len);
  int (*tlsRead)(void *conn, uint8_t *buf, int size);
  void (*tlsClose)(void *conn);

  // Clients served at once: 0 = 3, what the Wio's 8 sockets leave; at most 6.
  int clients;
};

void decoysBegin(const DecoyBoard &board);
void decoysLoop();  // call it often; never blocks for long except while connecting
