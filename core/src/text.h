// Text handling for data that comes from outside: rows from the radio, attacker
// requests, replies built from them. Pure functions, no hardware: they are fuzzed on
// the PC (tests/fuzz).
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "traps.h"

// A row "$TYPE,field,...*XX" (XX = XOR of the bytes between $ and *). Checks the
// checksum, then splits row in place on commas, keeping empty fields. Returns the
// number of fields (at most max), or -1 for a damaged row.
int splitRow(char *row, char **fields, int max);

// Hex pairs into bytes, at most max of them. Stops at the first incomplete pair.
// Returns the number of bytes written.
int hexDecode(const char *hex, char *out, int max);

// Printable ASCII kept, \r and \n escaped, everything else as \xNN, so a log stays
// valid UTF-8. out is always NUL-terminated (size must be at least 1).
void printable(char *out, size_t size, const char *in, int len);

// Value of request header name (case-insensitive), made printable; "" if absent.
void headerValue(const Request &r, const char *name, char *out, size_t size);

// A complete HTTP/1.1 response. Returns what snprintf returns: the full length, which
// may be more than size - 1 if the reply did not fit.
int httpReply(char *out, size_t size, const char *server, int status, const char *body);
