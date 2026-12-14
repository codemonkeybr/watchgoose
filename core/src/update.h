// Online trap updates: what the device trusts and how it checks it.
//
// The repository publishes, next to the bundle, cves/update.json:
//   {"format":1,"version":2026121401,"bundle":"bundle.jsonl","size":188057,
//    "sha512":"<128 hex>"}
// and cves/update.sig: the 64-byte Ed25519 signature of update.json's exact bytes,
// made with the maintainer's private key (tools/sign_traps.py). The device holds the
// public key (update_key.h) and installs a bundle only if the signature is valid, the
// version is newer than the installed one and the bundle's size and SHA-512 match.
// HTTPS is not what makes an update trustworthy: the signature is.
#pragma once
#include <stddef.h>
#include <stdint.h>

#include "monocypher/monocypher-ed25519.h"

struct UpdateInfo {
  uint32_t version;   // YYYYMMDDNN, only ever grows
  uint32_t size;      // bundle bytes
  uint8_t sha512[64];
  char bundle[32];    // file name in the same folder, no path
};

enum UpdateResult { UPDATE_OK, UPDATE_BAD_SIGNATURE, UPDATE_BAD_FORMAT, UPDATE_NO_KEY };

// Checks the signature of json[0..len) with key, then parses it.
UpdateResult updateCheck(const char *json, size_t len, const uint8_t sig[64], const uint8_t key[32],
                         UpdateInfo &out);

// Parses without the signature check: for the copy the device saved after checking it,
// and for fuzzing. Rejects anything malformed or out of range.
bool updateParse(const char *json, size_t len, UpdateInfo &out);

// SHA-512 over a bundle as it streams in.
struct BundleHash {
  crypto_sha512_ctx ctx;
};
void hashStart(BundleHash &h);
void hashAdd(BundleHash &h, const uint8_t *data, size_t len);
void hashFinish(BundleHash &h, uint8_t out[64]);

// "https://host[:port]/path" or "http://..." (local tests). path keeps a trailing /.
struct Url {
  char host[64];
  char path[128];
  uint16_t port;
  bool tls;
};
bool parseUrl(const char *url, Url &out);
