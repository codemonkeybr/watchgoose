// Types for radio.ino, in a header so the Arduino builder's generated prototypes
// can see them.
#pragma once
#include <stdint.h>

static const int CAPTURE = 768;  // bytes kept per client

enum Kind { HTTP, DIALOG, CAPTURE_ONLY };

struct Service {
  int port;
  Kind kind;
  // DIALOG: steps[0] is sent on connect, each later one after a line from the client;
  // after the last, the connection closes. CAPTURE_ONLY: steps[0] is an optional
  // greeting. All servers claim to be the same Debian 11 machine.
  const char *steps[4];
  const uint8_t *binary;  // greeting with NUL bytes, instead of steps[0]
  int binaryLen;
};

struct Conn {
  int sock = -1;
  int port;
  const Service *service;
  uint8_t ip[4];
  int id;
  int len;
  uint8_t buf[CAPTURE];
  int step;               // DIALOG: steps sent so far
  int lineStart;          // DIALOG: where the current line begins in buf
  bool waiting;           // HTTP: request sent to main, reply pending
  unsigned long opened, lastByte, asked;
};
