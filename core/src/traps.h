// Traps: loaded from *.json in the trap folder of the SD card (/cves), matched
// against requests.
// Format: docs/DESIGN.md. Match strings live in RAM; titles and replies stay on
// the card and are read when a trap fires.
#pragma once
#include <Arduino.h>

enum Severity : uint8_t { SEV_UNKNOWN, SEV_INFO, SEV_LOW, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL };

// Pieces of one request. Not NUL-terminated: binary protocols may contain NUL.
struct Request {
  const char *method; int methodLen;
  const char *path; int pathLen;
  const char *headers; int headersLen;
  const char *body; int bodyLen;
  const char *all; int allLen;
};

// Splits an HTTP request; anything else becomes body only.
void parseRequest(const char *buf, int len, Request &r);

// Loads every trap file. Calls progress(loaded) now and then. Returns the count.
int trapsLoad(void (*progress)(int loaded));
// Optional, for boards short of RAM: once loaded, the match text (~25 KB, read-only
// from then on) is handed to `keep`, which may copy it somewhere readable outside the
// heap (the CYD maps a flash partition) and return where; nullptr keeps it in RAM.
void trapsSetTextStore(const char *(*keep)(const char *text, size_t len));
const char *trapsDir();  // folder the traps came from, "" if none found
const char *trapsBundleInfo();  // last bundle read: size, traps, errors ("" if none)
int trapsCount();
size_t trapsMemory();  // bytes of RAM in use by the trap tables

// Fills hits with trap indexes, CVE traps before families. Returns how many.
int trapsMatch(const Request &r, int *hits, int maxHits);

const char *trapId(int i);
Severity trapSeverity(int i);
bool trapLowConfidence(int i);
const char *severityName(Severity s);

// From the trap file: the fake reply (false if it has none) and the title.
bool trapResponse(int i, int &status, char *body, size_t bodySize);
bool trapTitle(int i, char *title, size_t size);

// Case-insensitive (nocase) or exact search for needle in hay[0..len).
bool contains(const char *hay, int len, const char *needle, bool nocase);
