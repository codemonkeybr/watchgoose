#include "text.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int splitRow(char *row, char **fields, int max) {
  if (row[0] != '$' || max < 1) return -1;
  char *star = strrchr(row, '*');
  if (!star) return -1;
  uint8_t sum = 0;
  for (char *p = row + 1; p < star; p++) sum ^= *p;
  char *end;
  const unsigned long given = strtoul(star + 1, &end, 16);
  if (end == star + 1 || given != sum) return -1;
  *star = 0;
  // Not strtok: an empty last field (a request with no data) must be kept.
  int n = 0;
  for (char *p = row + 1; p && n < max;) {
    fields[n++] = p;
    p = strchr(p, ',');
    if (p) *p++ = 0;
  }
  return n;
}

int hexDecode(const char *hex, char *out, int max) {
  int n = 0;
  for (; hex[0] && hex[1] && n < max; hex += 2) {
    const char pair[3] = {hex[0], hex[1], 0};
    out[n++] = (char)strtol(pair, nullptr, 16);
  }
  return n;
}

void printable(char *out, size_t size, const char *in, int len) {
  size_t n = 0;
  for (int i = 0; i < len && n + 5 < size; i++) {
    const uint8_t c = in[i];
    if (c >= 32 && c < 127) {
      out[n++] = c;
    } else if (c == '\r') {
      out[n++] = '\\';
      out[n++] = 'r';
    } else if (c == '\n') {
      out[n++] = '\\';
      out[n++] = 'n';
    } else {
      n += snprintf(out + n, size - n, "\\x%02X", c);
    }
  }
  out[n] = 0;
}

void headerValue(const Request &r, const char *name, char *out, size_t size) {
  out[0] = 0;
  const int n = strlen(name);
  for (int i = 0; i + n < r.headersLen; i++) {
    if ((i == 0 || r.headers[i - 1] == '\n') && !strncasecmp(r.headers + i, name, n) &&
        r.headers[i + n] == ':') {
      int start = i + n + 1;
      while (start < r.headersLen && r.headers[start] == ' ') start++;
      int end = start;
      while (end < r.headersLen && r.headers[end] != '\r' && r.headers[end] != '\n') end++;
      printable(out, size, r.headers + start, end - start);
      return;
    }
  }
}

static const char *reason(int status) {
  switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 302: return "Found";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 500: return "Internal Server Error";
    default: return "Service Unavailable";
  }
}

int httpReply(char *out, size_t size, const char *server, int status, const char *body) {
  return snprintf(out, size,
                  "HTTP/1.1 %d %s\r\nServer: %s\r\nContent-Type: text/html\r\n"
                  "Content-Length: %d\r\nConnection: close\r\n\r\n%s",
                  status, reason(status), server, (int)strlen(body), body);
}
