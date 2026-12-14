#include "update.h"

#include <ArduinoJson.h>
#include <stdlib.h>
#include <string.h>


static const uint32_t MAX_BUNDLE = 2u * 1024 * 1024;  // far above today's ~190 KB

static bool safeName(const char *name) {
  if (!name || !*name || strlen(name) >= sizeof(UpdateInfo::bundle)) return false;
  if (name[0] == '.') return false;  // also rules out ".."
  for (const char *p = name; *p; p++) {
    const char c = *p;
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                    c == '.' || c == '-' || c == '_';
    if (!ok) return false;
  }
  return true;
}

static int hexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool updateParse(const char *json, size_t len, UpdateInfo &out) {
  memset(&out, 0, sizeof(out));
  JsonDocument doc;
  if (deserializeJson(doc, json, len)) return false;
  if ((doc["format"] | 0) != 1) return false;
  if (!doc["version"].is<uint32_t>() || !doc["size"].is<uint32_t>()) return false;
  out.version = doc["version"];
  out.size = doc["size"];
  if (!out.version || !out.size || out.size > MAX_BUNDLE) return false;
  const char *name = doc["bundle"];
  if (!safeName(name)) return false;
  strncpy(out.bundle, name, sizeof(out.bundle) - 1);
  const char *hex = doc["sha512"];
  if (!hex || strlen(hex) != 128) return false;
  for (int i = 0; i < 64; i++) {
    const int hi = hexValue(hex[2 * i]), lo = hexValue(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.sha512[i] = (uint8_t)(hi << 4 | lo);
  }
  return true;
}

UpdateResult updateCheck(const char *json, size_t len, const uint8_t sig[64], const uint8_t key[32],
                         UpdateInfo &out) {
  memset(&out, 0, sizeof(out));
  bool keySet = false;
  for (int i = 0; i < 32; i++) keySet |= key[i] != 0;
  if (!keySet) return UPDATE_NO_KEY;
  if (crypto_ed25519_check(sig, key, (const uint8_t *)json, len) != 0) return UPDATE_BAD_SIGNATURE;
  return updateParse(json, len, out) ? UPDATE_OK : UPDATE_BAD_FORMAT;
}

void hashStart(BundleHash &h) { crypto_sha512_init(&h.ctx); }
void hashAdd(BundleHash &h, const uint8_t *data, size_t len) { crypto_sha512_update(&h.ctx, data, len); }
void hashFinish(BundleHash &h, uint8_t out[64]) { crypto_sha512_final(&h.ctx, out); }

bool parseUrl(const char *url, Url &out) {
  memset(&out, 0, sizeof(out));
  const char *rest;
  if (!strncmp(url, "https://", 8)) {
    out.tls = true;
    out.port = 443;
    rest = url + 8;
  } else if (!strncmp(url, "http://", 7)) {
    out.port = 80;
    rest = url + 7;
  } else {
    return false;
  }
  const char *slash = strchr(rest, '/');
  const char *hostEnd = slash ? slash : rest + strlen(rest);
  const char *colon = (const char *)memchr(rest, ':', hostEnd - rest);
  const char *nameEnd = colon ? colon : hostEnd;
  const size_t hostLen = nameEnd - rest;
  if (!hostLen || hostLen >= sizeof(out.host)) return false;
  for (const char *p = rest; p < nameEnd; p++)
    if (*p == ',' || *p == '*' || *p == ' ' || (unsigned char)*p < 33) return false;  // breaks rows
  memcpy(out.host, rest, hostLen);
  if (colon) {
    char *end;
    const long port = strtol(colon + 1, &end, 10);
    if (end != hostEnd || port < 1 || port > 65535) return false;
    out.port = (uint16_t)port;
  }
  const char *path = slash ? slash : "/";
  if (strlen(path) >= sizeof(out.path)) return false;
  for (const char *p = path; *p; p++)
    if (*p == ',' || *p == '*' || (unsigned char)*p < 33) return false;
  strcpy(out.path, path);
  return true;
}
