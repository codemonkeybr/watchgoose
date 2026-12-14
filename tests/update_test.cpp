// Runs core/src/update.cpp on the PC: signatures made by OpenSSL (as
// tools/sign_traps.py makes them) must verify, anything tampered must not, and the
// bundle's SHA-512 must match what tools/gen_traps.py wrote into update.json.
//   update_test <update.json> <update.sig> <public key, 32 raw bytes> <bundle.jsonl>
// Built and run by tests/run.sh. Exit code = number of failures.
#include <stdio.h>
#include <string.h>

#include <string>
#include <vector>

#include "update.h"

std::string SD_ROOT;  // the SD stand-in that core/ links against; unused here
SDClass SD;

static int fails = 0;

static void check(const char *name, bool ok) {
  if (!ok) fails++;
  printf("%s %s\n", ok ? "ok  " : "FAIL", name);
}

static std::vector<uint8_t> slurp(const char *path) {
  std::vector<uint8_t> data;
  FILE *f = fopen(path, "rb");
  if (!f) return data;
  int c;
  while ((c = fgetc(f)) != EOF) data.push_back((uint8_t)c);
  fclose(f);
  return data;
}

int main(int argc, char **argv) {
  if (argc != 5) return 99;
  std::vector<uint8_t> json = slurp(argv[1]), sig = slurp(argv[2]), key = slurp(argv[3]),
                       bundle = slurp(argv[4]);
  if (sig.size() != 64 || key.size() != 32 || json.empty() || bundle.empty()) return 98;
  const char *text = (const char *)json.data();
  UpdateInfo info;

  check("genuine signature accepted",
        updateCheck(text, json.size(), sig.data(), key.data(), info) == UPDATE_OK && info.version > 0);

  std::vector<uint8_t> tampered = json;
  tampered[tampered.size() / 2] ^= 1;
  check("tampered update.json rejected",
        updateCheck((const char *)tampered.data(), tampered.size(), sig.data(), key.data(), info) ==
            UPDATE_BAD_SIGNATURE);

  std::vector<uint8_t> otherKey = key;
  otherKey[0] ^= 0x40;
  check("other key rejected",
        updateCheck(text, json.size(), sig.data(), otherKey.data(), info) != UPDATE_OK);

  const uint8_t zero[32] = {0};
  check("no key configured", updateCheck(text, json.size(), sig.data(), zero, info) == UPDATE_NO_KEY);

  UpdateInfo parsed;
  updateParse(text, json.size(), parsed);
  BundleHash h;
  hashStart(h);
  hashAdd(h, bundle.data(), bundle.size());
  uint8_t digest[64];
  hashFinish(h, digest);
  check("bundle SHA-512 and size match update.json",
        !memcmp(digest, parsed.sha512, 64) && parsed.size == bundle.size());

  const std::string sha(128, 'a');
  auto bad = [&](const char *name, const std::string &j) {
    check(name, !updateParse(j.data(), j.size(), info));
  };
  bad("rejects path in bundle name",
      R"({"format":1,"version":5,"bundle":"../x","size":10,"sha512":")" + sha + "\"}");
  bad("rejects slash in bundle name",
      R"({"format":1,"version":5,"bundle":"a/b","size":10,"sha512":")" + sha + "\"}");
  bad("rejects size 0", R"({"format":1,"version":5,"bundle":"b","size":0,"sha512":")" + sha + "\"}");
  bad("rejects huge size",
      R"({"format":1,"version":5,"bundle":"b","size":99999999,"sha512":")" + sha + "\"}");
  bad("rejects short hash", R"({"format":1,"version":5,"bundle":"b","size":10,"sha512":"abc"})");
  bad("rejects other format", R"({"format":2,"version":5,"bundle":"b","size":10,"sha512":")" + sha + "\"}");
  bad("rejects negative version",
      R"({"format":1,"version":-5,"bundle":"b","size":10,"sha512":")" + sha + "\"}");

  Url u;
  check("url https", parseUrl("https://raw.githubusercontent.com/o/r/main/sdcard/cves/", u) &&
                         u.tls && u.port == 443 && !strcmp(u.host, "raw.githubusercontent.com") &&
                         !strcmp(u.path, "/o/r/main/sdcard/cves/"));
  check("url http with port", parseUrl("http://10.0.0.5:8000/cves/", u) && !u.tls && u.port == 8000 &&
                                  !strcmp(u.host, "10.0.0.5") && !strcmp(u.path, "/cves/"));
  check("url rejects ftp", !parseUrl("ftp://x/", u));
  check("url rejects bad port", !parseUrl("http://x:99999/", u) && !parseUrl("http://x:/", u));
  check("url rejects comma (would break rows)", !parseUrl("https://a,b/", u));

  printf("%d failed\n", fails);
  return fails;
}
