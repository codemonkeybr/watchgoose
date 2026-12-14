// A trap bundle (cves/bundle.jsonl) that is damaged or hostile: it will come over the
// network one day. Loads it, then runs requests against whatever traps it produced.
#include <unistd.h>

#include "common.h"

static std::string bundlePath;

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  char dir[] = "/tmp/watchgoose-fuzz-XXXXXX";
  if (!mkdtemp(dir)) abort();
  SD_ROOT = dir;
  mkdir((SD_ROOT + "/cves").c_str(), 0700);
  bundlePath = SD_ROOT + "/cves/bundle.jsonl";
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FILE *f = fopen(bundlePath.c_str(), "wb");
  if (!f) abort();
  fwrite(data, 1, size, f);
  fclose(f);
  trapsLoad(nullptr);
  static const char *requests[] = {
      "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
      "GET /cgi-bin/.%2e/.%2e/etc/passwd HTTP/1.1\r\nUser-Agent: () { :; }\r\n\r\n",
      "POST /a HTTP/1.1\r\nHost: x\r\n\r\n${jndi:ldap://x}",
      "root\r\nadmin\r\n",
  };
  for (const char *req : requests) handleRequest(req, strlen(req));
  return 0;
}
