// Shared by the fuzz targets: the PC stand-in for the SD card and the request path
// the device runs for every connection (boards/wio/main/main.ino, handleRequest).
#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <string>

#include "text.h"
#include "traps.h"

std::string SD_ROOT;
SDClass SD;

static const int CAPTURE = 768;  // the radio never sends more per request

// What main does with one request: match, build the reply, make the log fields.
static void handleRequest(const char *buf, int len) {
  Request r;
  parseRequest(buf, len, r);
  int hits[4];
  const int n = len ? trapsMatch(r, hits, 4) : 0;

  int status = 404;
  char body[520] = "";
  for (int i = 0; i < n; i++) {
    char title[48];
    trapTitle(hits[i], title, sizeof(title));
    if (trapResponse(hits[i], status, body, sizeof(body))) break;
  }
  char reply[800];
  httpReply(reply, sizeof(reply), "Apache/2.4.49 (Unix)", status, body);

  char field[400];
  printable(field, sizeof(field), r.method, r.methodLen);
  printable(field, sizeof(field), r.path, r.pathLen);
  headerValue(r, "User-Agent", field, sizeof(field));
  printable(field, sizeof(field), buf, len);
  char tiny[6];  // the screen line uses short buffers too
  printable(tiny, sizeof(tiny), r.path, r.pathLen);
}
